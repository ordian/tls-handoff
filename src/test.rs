//! The experiment. Proxies are real processes; clients and backend run in this one.

use crate::peer::{self, Ctl, Pair, Registry};
use crate::{audit, certs};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout, Duration, Instant};

type Result<T> = std::result::Result<T, String>;
type Event = HashMap<String, String>;

struct Env {
    dir: PathBuf,
    backend: SocketAddr,
    proxy_addr: SocketAddr,
    registry: Registry,
    proxies: Vec<Child>,
    /// Index of the proxy that owns the listener.
    current: usize,
    tls: Arc<rustls::ClientConfig>,
    /// Options that every proxy of this test gets: --suite and --backend-tls.
    common: Vec<String>,
    next_id: u64,
}

impl Drop for Env {
    fn drop(&mut self) {
        for p in &mut self.proxies {
            let _ = p.kill();
            let _ = p.wait();
        }
    }
}

fn run_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/test-runs").join(name)
}

/// Poll until `f` gives a value.
async fn wait_for<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> Result<T> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(v) = f() {
            return Ok(v);
        }
        if Instant::now() > deadline {
            return Err(format!("timeout: {what}"));
        }
        sleep(Duration::from_millis(1)).await;
    }
}

impl Env {
    /// Start a backend and the first proxy. `args` are extra proxy options. --suite and
    /// --backend-tls also apply to the peers and to later proxies.
    async fn new(name: &str, args: &[&str]) -> Result<Self> {
        let dir = run_dir(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        certs::create(&dir);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.map_err(|e| e.to_string())?;
        let backend = listener.local_addr().unwrap();
        let registry = Registry::default();
        let option = |name| args.chunks(2).find(|a| a[0] == name).map(|a| a[1]);
        let suites = [option("--suite").map_or(0x1301, |s| u16::from_str_radix(s, 16).unwrap())];
        let backend_tls = option("--backend-tls").map(|_| certs::server(&dir, &suites));
        let is_common = |a: &&[&str]| ["--suite", "--backend-tls"].contains(&a[0]);
        let common = args.chunks(2).filter(is_common).flatten().map(|a| a.to_string()).collect();
        tokio::spawn(peer::backend(listener, backend_tls, registry.clone(), || Ctl::new(8192, Duration::from_millis(2))));
        let mut env = Self {
            tls: certs::client(&dir, &suites),
            common,
            proxy_addr: "127.0.0.1:0".parse().unwrap(),
            dir, backend, registry, proxies: vec![], current: 0, next_id: 1,
        };
        env.start_proxy(false, &args.chunks(2).filter(|a| !is_common(a)).flatten().copied().collect::<Vec<_>>())?;
        let ready = env.wait_event("ready", None).await?;
        env.proxy_addr = ready["addr"].parse().unwrap();
        Ok(env)
    }

    /// How many sides of the proxy speak TLS.
    fn tls_legs(&self) -> usize {
        1 + self.common.contains(&"--backend-tls".to_string()) as usize
    }

    fn start_proxy(&mut self, takeover: bool, args: &[&str]) -> Result<u32> {
        let n = self.proxies.len();
        let sock = |i: usize| self.dir.join(format!("control-{i}"));
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("proxy").arg("--listen").arg(self.proxy_addr.to_string());
        cmd.arg("--backend").arg(self.backend.to_string());
        cmd.arg("--dir").arg(&self.dir).arg("--control").arg(sock(n));
        if takeover {
            cmd.arg("--takeover").arg(sock(self.current));
        }
        let log = std::fs::File::create(self.dir.join(format!("stderr-{n}"))).unwrap();
        let child = cmd.args(&self.common).args(args).stdin(Stdio::null()).stderr(log).spawn().map_err(|e| e.to_string())?;
        let pid = child.id();
        self.proxies.push(child);
        Ok(pid)
    }

    fn events(&self, kind: &str) -> Vec<Event> {
        let text = std::fs::read_to_string(self.dir.join("events")).unwrap_or_default();
        text.lines()
            .map(|l| l.split(' ').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect())
            .filter(|e: &Event| e.get("event").is_some_and(|k| k == kind))
            .collect()
    }

    async fn wait_event(&self, kind: &str, pid: Option<u32>) -> Result<Event> {
        let matches = |e: &Event| pid.is_none_or(|p| e["pid"] == p.to_string());
        wait_for(&format!("event {kind}"), || self.events(kind).into_iter().find(matches)).await
    }

    /// Start a new proxy that takes over, and wait until the old one has exited.
    async fn replace(&mut self, args: &[&str]) -> Result<()> {
        let old = self.current;
        let pid = self.start_proxy(true, args)?;
        self.wait_event("ready", Some(pid)).await?;
        self.current = self.proxies.len() - 1;
        self.exited(old).await
    }

    async fn exited(&mut self, index: usize) -> Result<()> {
        let status = wait_for("exit of a proxy", || self.proxies[index].try_wait().unwrap()).await?;
        status.success().then_some(()).ok_or(format!("proxy: {status}"))
    }

    /// Start a new proxy that is expected to fail, and wait until it is gone and the
    /// current one has noticed.
    async fn failed_replace(&mut self, args: &[&str]) -> Result<()> {
        let failures = self.events("handover_failed").len();
        self.start_proxy(true, args)?;
        let status = wait_for("end of the new proxy", || self.proxies.last_mut().unwrap().try_wait().unwrap()).await?;
        ensure(!status.success(), "the new proxy should have failed")?;
        wait_for("failure noticed", || (self.events("handover_failed").len() > failures).then_some(())).await
    }

    /// Ask the current proxy to start a KeyUpdate on all its connections.
    fn proxy_rekey(&self) {
        let pid = nix::unistd::Pid::from_raw(self.proxies[self.current].id() as i32);
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGUSR1).unwrap();
    }

    /// Buffer sizes at the latest handoff of this connection.
    fn frozen(&self, pair: &Pair, field: &str) -> Result<usize> {
        let port = pair.client.port.load(SeqCst).to_string();
        let event = self.events("frozen").into_iter().rfind(|e| e["port"] == port);
        Ok(event.ok_or("the connection was not handed off")?[field].parse().unwrap())
    }

    /// Every one of `n` connections moved `times` times.
    fn moved(&self, n: usize, times: usize) -> Result<()> {
        let count = self.events("resumed").len();
        ensure(count == n * times, format!("{count} connections moved, expected {}", n * times))
    }

    fn connect_with(&mut self, max_chunk: usize, gap: Duration) -> Pair {
        self.start(Pair { id: self.next_id, client: Ctl::new(max_chunk, gap), backend: Ctl::new(max_chunk, gap) })
    }

    fn start(&mut self, pair: Pair) -> Pair {
        self.next_id += 1;
        self.registry.lock().unwrap().insert(pair.id, pair.clone());
        tokio::spawn(peer::client(self.proxy_addr, self.tls.clone(), pair.clone()));
        pair
    }

    /// Neither side sends anything until told to.
    fn connect_silent(&mut self) -> Pair {
        let gap = Duration::from_millis(2);
        let pair = Pair { id: self.next_id, client: Ctl::new(8192, gap), backend: Ctl::new(8192, gap) };
        set_sending(std::slice::from_ref(&pair), false);
        self.start(pair)
    }

    fn connect(&mut self) -> Pair {
        self.connect_with(8192, Duration::from_millis(2))
    }

    /// End of every test: both sides finish, nothing may be lost, no nonce used twice.
    async fn finish(&self, pairs: &[Pair]) -> Result<String> {
        for p in pairs {
            for ctl in [&p.client, &p.backend] {
                ctl.set(|c| c.finish.store(true, SeqCst));
            }
        }
        let mut bytes = 0;
        for p in pairs {
            for (name, ctl) in [("client", &p.client), ("backend", &p.backend)] {
                let what = format!("clean end of {name} {}", p.id);
                let result = wait_for(&what, || ctl.result.lock().unwrap().clone()).await?;
                result.map_err(|e| format!("{name} {}: {e}", p.id))?;
            }
            for (name, from, to) in [("up", &p.client, &p.backend), ("down", &p.backend, &p.client)] {
                let (sent, received) = (from.sent.load(SeqCst), to.received.load(SeqCst));
                if sent != received {
                    return Err(format!("connection {} {name}: sent {sent}, received {received}", p.id));
                }
                bytes += sent;
            }
        }
        let (records, keys) = audit::check(&self.dir)?;
        Ok(format!("{:.1} MB checked, nonce audit: {records} records, {keys} keys", bytes as f64 / 1e6))
    }
}

fn ensure(ok: bool, what: impl Into<String>) -> Result<()> {
    if ok { Ok(()) } else { Err(what.into()) }
}

/// Fail if a peer has ended, successfully or not.
fn alive(pairs: &[Pair]) -> Result<()> {
    for p in pairs {
        for (name, ctl) in [("client", &p.client), ("backend", &p.backend)] {
            if let Some(r) = &*ctl.result.lock().unwrap() {
                return Err(format!("{name} {} ended early: {r:?}", p.id));
            }
        }
    }
    Ok(())
}

/// Wait until every connection has moved another `n` bytes in each direction that is open.
async fn progress(pairs: &[Pair], n: u64) -> Result<()> {
    let count = |p: &Pair| {
        [(&p.client, &p.backend), (&p.backend, &p.client)]
            .map(|(from, to)| if from.finish.load(SeqCst) { u64::MAX } else { to.received.load(SeqCst) })
    };
    let goal: Vec<_> = pairs.iter().map(|p| count(p).map(|c| c.saturating_add(n))).collect();
    let r = wait_for("traffic in both directions", || {
        let done = pairs.iter().zip(&goal).all(|(p, g)| count(p)[0] >= g[0] && count(p)[1] >= g[1]);
        (done || alive(pairs).is_err()).then_some(())
    });
    let r = r.await;
    alive(pairs)?;
    r
}

/// Wait until everything sent has arrived. Only useful while nobody sends.
async fn quiet(pairs: &[Pair]) -> Result<()> {
    wait_for("silence", || {
        let arrived = |a: &Ctl, b: &Ctl| a.sent.load(SeqCst) == b.received.load(SeqCst);
        pairs.iter().all(|p| arrived(&p.client, &p.backend) && arrived(&p.backend, &p.client)).then_some(())
    })
    .await
}

fn set_sending(pairs: &[Pair], on: bool) {
    pairs.iter().flat_map(|p| [&p.client, &p.backend]).for_each(|c| c.set(|c| c.sending.store(on, SeqCst)));
}

async fn t01_baseline(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs: Vec<_> = (0..10).map(|_| env.connect()).collect();
    progress(&pairs, 50_000).await?;
    let old = env.current;
    env.proxies[old].kill().map_err(|e| e.to_string())?;
    env.proxies[old].wait().map_err(|e| e.to_string())?;
    let pid = env.start_proxy(false, &[])?;
    env.current += 1;
    env.wait_event("ready", Some(pid)).await?;
    for p in &pairs {
        let r = wait_for("broken connection", || p.client.result.lock().unwrap().clone()).await?;
        ensure(r.is_err(), "a connection survived without a handoff")?;
    }
    let fresh = [env.connect()];
    progress(&fresh, 50_000).await?;
    env.finish(&fresh).await?;
    Ok("10 of 10 connections broke, a new one works".into())
}

async fn t02_one_handoff(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs = [env.connect()];
    progress(&pairs, 100_000).await?;
    env.replace(&[]).await?;
    env.moved(1, 1)?;
    progress(&pairs, 100_000).await?;
    env.finish(&pairs).await
}

async fn t03_many(name: &str, args: &[&str]) -> Result<String> {
    let (conns, rounds) = (100, 20);
    let mut env = Env::new(name, args).await?;
    let pairs: Vec<_> = (0..conns).map(|_| env.connect_with(8192, Duration::from_millis(5))).collect();
    progress(&pairs, 50_000).await?;
    for _ in 0..rounds {
        env.replace(&[]).await?;
        progress(&pairs, 20_000).await?;
    }
    env.moved(conns, rounds)?;
    let info = env.finish(&pairs).await?;
    let sorted = |field: &str| {
        let mut v: Vec<u64> = env.events("resumed").iter().map(|e| e[field].parse().unwrap()).collect();
        v.sort();
        v
    };
    let (pause, size) = (sorted("pause_ns"), sorted("message"));
    let us = |i: usize| pause[i] as f64 / 1e3;
    let n = pause.len();
    Ok(format!(
        "{info}\n        pause over {n} moves: median {:.0} us, p99 {:.0} us, max {:.0} us\n        \
         message: smallest {} B, median {} B, largest {} B",
        us(n / 2), us(n * 99 / 100), us(n - 1), size[0], size[n / 2], size[n - 1],
    ))
}

async fn t04_idle(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let mut pairs: Vec<_> = (0..5).map(|_| env.connect()).collect();
    progress(&pairs, 50_000).await?;
    set_sending(&pairs, false);
    // Five more that have been silent since their handshake.
    pairs.extend((0..5).map(|_| env.connect_silent()));
    quiet(&pairs).await?;
    sleep(Duration::from_millis(100)).await;
    env.replace(&[]).await?;
    sleep(Duration::from_millis(300)).await;
    env.replace(&[]).await?;
    env.moved(10, 2)?;
    alive(&pairs)?;
    set_sending(&pairs, true);
    progress(&pairs, 50_000).await?;
    env.finish(&pairs).await
}

/// A client that connects and says nothing cannot be moved. It must not hold up the
/// others for longer than HANDSHAKE_WAIT, and the old proxy stays until it is gone.
async fn t04_stalled_handshake(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let mut pairs = vec![env.connect(), env.connect()];
    progress(&pairs, 20_000).await?;
    let stalled = tokio::net::TcpStream::connect(env.proxy_addr).await.map_err(|e| e.to_string())?;
    sleep(Duration::from_millis(50)).await;
    let (old, start) = (env.current, Instant::now());
    let pid = env.start_proxy(true, &[])?;
    env.wait_event("ready", Some(pid)).await?;
    let waited = start.elapsed();
    env.current += 1;
    env.moved(2, 1)?;
    pairs.push(env.connect());
    progress(&pairs, 20_000).await?;
    ensure(env.proxies[old].try_wait().unwrap().is_none(), "the old proxy abandoned a connection")?;
    drop(stalled);
    env.exited(old).await?;
    env.finish(&pairs).await?;
    Ok(format!("others kept running, the replacement took {:.1} s instead of milliseconds", waited.as_secs_f64()))
}

async fn t05_partial_record(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    // The held record has 3000 bytes of data: 5 header + 3000 + 1 type + 16 tag.
    let mut cuts: Vec<_> = [1, 4, 5, 6, 1000, 3021].map(|cut| (cut, "client_in")).into();
    if env.tls_legs() == 2 {
        cuts.extend([1, 5, 3021].map(|cut| (cut, "backend_in")));
    }
    let sender = |p: &Pair, side: &str| if side == "client_in" { p.client.clone() } else { p.backend.clone() };
    let pairs: Vec<_> = cuts.iter().map(|_| env.connect()).collect();
    progress(&pairs, 20_000).await?;
    let senders: Vec<_> = pairs.iter().zip(&cuts).map(|(p, (_, side))| sender(p, side)).collect();
    for (ctl, (cut, _)) in senders.iter().zip(&cuts) {
        ctl.set(|c| *c.hold.lock().unwrap() = Some(*cut));
    }
    wait_for("partial records", || senders.iter().all(|c| c.held.load(SeqCst)).then_some(())).await?;
    sleep(Duration::from_millis(50)).await; // let the proxy read them
    for round in 0..2 {
        env.replace(&[]).await?;
        for (p, &(cut, side)) in pairs.iter().zip(&cuts) {
            // With sabotage, the second old proxy never got the bytes.
            if round == 0 || !args.contains(&"--sabotage") {
                let held = env.frozen(p, side)?;
                ensure(held == cut, format!("proxy held {held} bytes of a record, expected {cut}"))?;
            }
        }
    }
    for ctl in &senders {
        ctl.set(|c| *c.hold.lock().unwrap() = None);
    }
    progress(&pairs, 20_000).await?;
    env.finish(&pairs).await
}

async fn t06_unsent(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs = [env.connect_with(16384, Duration::ZERO), env.connect_with(16384, Duration::ZERO)];
    progress(&pairs, 50_000).await?;
    pairs[0].client.set(|c| c.reading.store(false, SeqCst));
    pairs[1].backend.set(|c| c.reading.store(false, SeqCst));
    // Stuck means: the sender on the other side cannot get rid of anything any more.
    let stuck = [pairs[0].backend.clone(), pairs[1].client.clone()];
    let mut last = [0, 0];
    loop {
        sleep(Duration::from_millis(300)).await;
        let now = [stuck[0].sent.load(SeqCst), stuck[1].sent.load(SeqCst)];
        if now == last {
            break;
        }
        last = now;
    }
    let mut held = [0, 0];
    for round in 0..2 {
        env.replace(&[]).await?;
        if round == 0 {
            held = [env.frozen(&pairs[0], "client_out")?, env.frozen(&pairs[1], "backend_out")?];
            ensure(held[0] > 0 && held[1] > 0, "nothing was unsent, the test proves nothing")?;
        }
    }
    pairs[0].client.set(|c| c.reading.store(true, SeqCst));
    pairs[1].backend.set(|c| c.reading.store(true, SeqCst));
    progress(&pairs, 1_000_000).await?;
    let info = env.finish(&pairs).await?;
    let largest = env.events("resumed").iter().map(|e| e["message"].parse::<usize>().unwrap()).max();
    Ok(format!("{info}; unsent: {} B to client, {} B to backend; largest message {} B", held[0], held[1], largest.unwrap()))
}

async fn t07_key_updates(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs: Vec<_> = (0..5).map(|_| env.connect()).collect();
    progress(&pairs, 20_000).await?;
    let rounds = 5;
    for round in 0..=rounds {
        // From the client, from the proxy, and from both at once.
        for who in 0..3 {
            if who != 1 {
                pairs.iter().for_each(|p| p.client.rekey());
                if env.tls_legs() == 2 {
                    pairs.iter().for_each(|p| p.backend.rekey());
                }
            }
            if who != 0 {
                env.proxy_rekey();
            }
            progress(&pairs, 20_000).await?;
        }
        if round < rounds {
            env.replace(&[]).await?;
        }
    }
    env.moved(5, rounds)?;
    // Before the first handoff rustls did the updates; the captured secrets were stale.
    let stale = env.events("extracted").iter().filter(|e| e["updates"] != "0").count();
    ensure(stale == 10 * env.tls_legs(), format!("only {stale} directions had updates before extraction"))?;
    // After it, each TLS leg had at least 4 per round (2 asked by the peer, 2 by us).
    let (_, keys) = audit::check(&env.dir)?;
    ensure(keys >= 5 * 4 * rounds * env.tls_legs(), format!("only {keys} sending keys used"))?;
    env.finish(&pairs).await
}

/// The client asks for a KeyUpdate while the backend is silent. rustls then holds the
/// reply back until it sends something, and the handoff comes first.
async fn t07_hidden_reply(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs: Vec<_> = (0..3).map(|_| env.connect()).collect();
    progress(&pairs, 20_000).await?;
    set_sending(&pairs, false);
    quiet(&pairs).await?;
    pairs.iter().for_each(|p| p.client.rekey());
    sleep(Duration::from_millis(100)).await;
    env.replace(&[]).await?;
    // The same again with our record code on the old side.
    pairs.iter().for_each(|p| p.client.rekey());
    sleep(Duration::from_millis(100)).await;
    env.replace(&[]).await?;
    set_sending(&pairs, true);
    progress(&pairs, 20_000).await?;
    env.finish(&pairs).await
}

/// If the captured secret cannot be matched to the key, the connection must stay.
async fn t07_no_match(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, &[args, &["--derive-limit", "0"]].concat()).await?;
    let pairs = [env.connect(), env.connect()];
    progress(&pairs, 20_000).await?;
    pairs[0].client.rekey();
    progress(&pairs, 20_000).await?;
    let old = env.current;
    let pid = env.start_proxy(true, &[])?;
    env.current += 1;
    env.wait_event("ready", Some(pid)).await?;
    env.moved(1, 1)?;
    ensure(env.events("kept").len() == 1, "one connection should have stayed")?;
    progress(&pairs, 20_000).await?;
    let info = env.finish(&pairs).await?;
    env.exited(old).await?;
    Ok(info)
}

async fn t08_half_close(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let pairs: Vec<_> = (0..4).map(|_| env.connect()).collect();
    progress(&pairs, 20_000).await?;
    let finish = |c: &Arc<Ctl>| c.set(|c| c.finish.store(true, SeqCst));
    finish(&pairs[0].client);
    finish(&pairs[1].backend);
    progress(&pairs, 20_000).await?;
    env.replace(&[]).await?;
    progress(&pairs, 20_000).await?;
    finish(&pairs[2].client);
    finish(&pairs[3].backend);
    progress(&pairs, 20_000).await?;
    env.replace(&[]).await?;
    env.moved(4, 2)?;
    progress(&pairs, 20_000).await?;
    env.finish(&pairs).await
}

/// Kill the new proxy at a chosen point while it takes over 4 connections. `survivors`
/// must keep working in the old one, the others must be closed, and a later handoff
/// must work. The nonce audit in `finish` shows that no process encrypted after giving
/// a connection away.
async fn crash(name: &str, args: &[&str], old_args: &[&str], die_at: &str, survivors: usize) -> Result<String> {
    let mut env = Env::new(name, &[args, old_args].concat()).await?;
    let pairs: Vec<_> = (0..4).map(|_| env.connect()).collect();
    progress(&pairs, 20_000).await?;
    env.failed_replace(&["--die-at", die_at]).await?;
    let broken = |p: &Pair| p.client.result.lock().unwrap().is_some();
    wait_for("closed connections", || (pairs.iter().filter(|p| broken(p)).count() == 4 - survivors).then_some(())).await?;
    let (dead, mut living): (Vec<_>, Vec<_>) = pairs.into_iter().partition(broken);
    for p in &dead {
        clean_break(p)?;
    }
    progress(&living, 50_000).await?;
    ensure(living.len() == survivors, format!("{} survivors, expected {survivors}", living.len()))?;
    living.push(env.connect()); // the old proxy accepts again
    progress(&living, 20_000).await?;
    env.replace(&[]).await?;
    progress(&living, 20_000).await?;
    env.finish(&living).await?;
    Ok(format!("{} closed, {survivors} stayed in the old proxy, no nonce reused", dead.len()))
}

/// A lost connection must end by being closed, not by wrong data.
fn clean_break(p: &Pair) -> Result<()> {
    match &*p.client.result.lock().unwrap() {
        Some(Err(e)) if e.contains("close_notify") || e.starts_with("read:") || e.starts_with("write:") => Ok(()),
        other => Err(format!("client {} ended with {other:?}", p.id)),
    }
}

async fn t09_random_kill(name: &str, args: &[&str]) -> Result<String> {
    // Stretch the handoff, which takes only a few ms, so that the kills land inside it.
    let slow = ["--send-delay-ms", "1"];
    let mut env = Env::new(name, &[args, &slow].concat()).await?;
    let (mut lost, mut interrupted, rounds) = (0, 0, 25);
    let mut pairs: Vec<Pair> = Vec::new();
    for round in 0..rounds {
        while pairs.len() < 40 {
            pairs.push(env.connect());
        }
        progress(&pairs, 5_000).await?;
        let (moved, failures) = (env.events("resumed").len(), env.events("handover_failed").len());
        env.start_proxy(true, &[])?;
        // Kill after a different number of moved connections each time.
        let target = moved + 1 + round * 37 % 38;
        wait_for("moves", || (env.events("resumed").len() >= target).then_some(())).await?;
        let new = env.proxies.last_mut().unwrap();
        new.kill().map_err(|e| e.to_string())?;
        new.wait().map_err(|e| e.to_string())?;
        // Either the old proxy noticed and goes on, or it had handed over everything.
        let old = env.current;
        let gone = wait_for("the old proxy to react", || {
            let exited = env.proxies[old].try_wait().unwrap().is_some();
            (exited || env.events("handover_failed").len() > failures).then_some(exited)
        })
        .await?;
        if gone {
            let pid = env.start_proxy(false, &slow)?;
            env.current = env.proxies.len() - 1;
            env.wait_event("ready", Some(pid)).await?;
        } else {
            interrupted += 1;
        }
        sleep(Duration::from_millis(50)).await;
        for p in pairs.extract_if(.., |p| p.client.result.lock().unwrap().is_some()) {
            clean_break(&p)?;
            lost += 1;
        }
    }
    progress(&pairs, 5_000).await?;
    env.finish(&pairs).await?;
    ensure(interrupted >= rounds / 2, format!("only {interrupted} handoffs were interrupted, the test proves little"))?;
    Ok(format!("{rounds} kills, {interrupted} in the middle of a handoff, {lost} connections closed, no nonce reused"))
}

async fn t10_version(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let mut pairs = vec![env.connect(), env.connect()];
    progress(&pairs, 20_000).await?;
    env.failed_replace(&["--format-version", "2"]).await?;
    env.moved(0, 0)?;
    progress(&pairs, 50_000).await?;
    pairs.push(env.connect());
    progress(&pairs, 20_000).await?;
    env.replace(&[]).await?;
    env.moved(3, 1)?;
    progress(&pairs, 20_000).await?;
    env.finish(&pairs).await
}

async fn t11_new_connections(name: &str, args: &[&str]) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    let (addr, tls, registry) = (env.proxy_addr, env.tls.clone(), env.registry.clone());
    let started = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    // Four new connections every millisecond, each lives about 10 ms and is fully checked.
    let opener = tokio::spawn({
        let (started, stop) = (started.clone(), stop.clone());
        async move {
            let mut all = tokio::task::JoinSet::new();
            while !stop.load(SeqCst) {
                for _ in 0..4 {
                    let id = 1000 + started.fetch_add(1, SeqCst);
                    let ctl = || Ctl::new(4096, Duration::from_millis(1));
                    let pair = Pair { id, client: ctl(), backend: ctl() };
                    registry.lock().unwrap().insert(id, pair.clone());
                    all.spawn(short_connection(addr, tls.clone(), pair));
                }
                sleep(Duration::from_millis(1)).await;
            }
            let mut results = Vec::new();
            while let Some(r) = all.join_next().await {
                results.push(r.map_err(|e| e.to_string()).and_then(|r| r));
            }
            results
        }
    });
    let mut fewest = u64::MAX;
    for _ in 0..20 {
        let before = started.load(SeqCst);
        env.replace(&[]).await?;
        fewest = fewest.min(started.load(SeqCst) - before);
        sleep(Duration::from_millis(20)).await;
    }
    stop.store(true, SeqCst);
    let results = opener.await.map_err(|e| e.to_string())?;
    let errors: Vec<_> = results.iter().filter_map(|r| r.as_ref().err()).collect();
    ensure(errors.is_empty(), format!("{} of {} failed, first: {:?}", errors.len(), results.len(), errors.first()))?;
    ensure(fewest >= 4, "a replacement without new connections")?;
    let (records, _) = audit::check(&env.dir)?;
    let moved = env.events("resumed").len();
    Ok(format!(
        "{} opened, at least {fewest} during each of 20 replacements, 0 failed, {moved} moved, {records} records audited",
        results.len()
    ))
}

async fn short_connection(addr: SocketAddr, tls: Arc<rustls::ClientConfig>, pair: Pair) -> Result<()> {
    let stopper = {
        let pair = pair.clone();
        tokio::spawn(async move {
            sleep(Duration::from_millis(10)).await;
            for ctl in [&pair.client, &pair.backend] {
                ctl.set(|c| c.finish.store(true, SeqCst));
            }
        })
    };
    timeout(Duration::from_secs(10), peer::client(addr, tls, pair.clone())).await.map_err(|_| "timeout")??;
    let _ = stopper.await;
    wait_for("end of the backend side", || pair.backend.result.lock().unwrap().clone()).await??;
    for (from, to) in [(&pair.client, &pair.backend), (&pair.backend, &pair.client)] {
        ensure(from.sent.load(SeqCst) == to.received.load(SeqCst), "bytes lost")?;
    }
    Ok(())
}

/// Like test 2, but the client is `openssl s_client`. With `key_updates` it runs in its
/// interactive mode, where a line "K" makes OpenSSL update its key and ask us to.
async fn openssl_client(name: &str, args: &[&str], key_updates: bool) -> Result<String> {
    let mut env = Env::new(name, args).await?;
    // OpenSSL takes digits as data in both modes. See `peer::DIGITS`.
    let id = peer::DIGITS >> 1 | 1234;
    let pair = Pair { id, client: Ctl::new(1, Duration::ZERO), backend: Ctl::new(8192, Duration::from_millis(2)) };
    env.registry.lock().unwrap().insert(id, pair.clone());
    let mut cmd = tokio::process::Command::new("openssl");
    let suite = env.tls.crypto_provider().cipher_suites[0].suite();
    let suite = format!("{suite:?}").replace("TLS13", "TLS"); // rustls name to OpenSSL name
    cmd.args(["s_client", "-tls1_3", "-ciphersuites", &suite, "-verify_return_error"]);
    cmd.args(["-servername", "localhost", "-connect", &env.proxy_addr.to_string()]);
    cmd.arg("-CAfile").arg(env.dir.join("cert.pem")).arg(if key_updates { "-brief" } else { "-quiet" });
    let log = std::fs::File::create(env.dir.join("s_client")).unwrap();
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(log).kill_on_drop(true).spawn().map_err(|e| e.to_string())?;
    let (mut stdin, mut stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());

    let ctl = pair.client.clone();
    let writer = tokio::spawn(async move {
        stdin.write_all(&id.to_be_bytes()).await?;
        let mut buf = [0; 3000];
        while !ctl.finish.load(SeqCst) {
            if ctl.rekeys.swap(0, SeqCst) > 0 {
                // s_client looks for commands at the start of each read, so stand alone.
                sleep(Duration::from_millis(30)).await;
                stdin.write_all(b"K\n").await?;
                sleep(Duration::from_millis(30)).await;
            }
            peer::pattern(peer::up_seed(id), ctl.sent.load(SeqCst), &mut buf);
            stdin.write_all(&buf).await?;
            ctl.sent.fetch_add(buf.len() as u64, SeqCst);
            sleep(Duration::from_millis(2)).await;
        }
        Ok::<_, std::io::Error>(stdin)
    });
    let ctl = pair.client.clone();
    let reader = tokio::spawn(async move {
        let (mut buf, mut want) = (vec![0; 16384], vec![0; 16384]);
        loop {
            let n = stdout.read(&mut buf).await.map_err(|e| e.to_string())?;
            let pos = ctl.received.fetch_add(n as u64, SeqCst);
            peer::pattern(peer::down_seed(id), pos, &mut want[..n]);
            ensure(buf[..n] == want[..n], format!("wrong byte after {pos}"))?;
            if n == 0 {
                return Ok::<_, String>(());
            }
        }
    });

    let pairs = [pair.clone()];
    progress(&pairs, 100_000).await?;
    for _ in 0..3 {
        if key_updates {
            pair.client.rekeys.store(1, SeqCst);
            sleep(Duration::from_millis(100)).await;
            env.proxy_rekey();
            progress(&pairs, 50_000).await?;
        }
        env.replace(&[]).await?;
        progress(&pairs, 100_000).await?;
    }
    env.moved(1, 3)?;
    if key_updates {
        let (_, keys) = audit::check(&env.dir)?;
        ensure(keys >= 5, format!("only {keys} sending keys, key updates did not happen"))?;
    }
    // Stop our writer, let everything arrive, then the backend closes and s_client exits.
    pair.client.finish.store(true, SeqCst);
    let stdin = writer.await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())?;
    wait_for("bytes from s_client", || {
        (pair.backend.received.load(SeqCst) == pair.client.sent.load(SeqCst)).then_some(())
    })
    .await?;
    pair.backend.set(|c| c.finish.store(true, SeqCst));
    let status = timeout(Duration::from_secs(5), child.wait()).await.map_err(|_| "s_client did not exit")?.unwrap();
    drop(stdin);
    ensure(status.success(), format!("s_client: {status}"))?;
    reader.await.map_err(|e| e.to_string())??;
    *pair.client.result.lock().unwrap() = Some(Ok(()));
    env.finish(&pairs).await
}

async fn t09_before_message(n: &str, args: &[&str]) -> Result<String> {
    crash(n, args, &[], "listener", 4).await
}
async fn t09_before_send(n: &str, args: &[&str]) -> Result<String> {
    // The new proxy dies while the old one, already past extraction, is about to send.
    crash(n, args, &["--send-delay-ms", "200"], "listener-acked", 4).await
}
async fn t09_received(n: &str, args: &[&str]) -> Result<String> {
    crash(n, args, &[], "received:2", 2).await
}
async fn t09_before_ack(n: &str, args: &[&str]) -> Result<String> {
    crash(n, args, &[], "before-ack:2", 2).await
}
async fn t12_openssl(n: &str, args: &[&str]) -> Result<String> {
    openssl_client(n, args, false).await
}
async fn t12_openssl_key_updates(n: &str, args: &[&str]) -> Result<String> {
    openssl_client(n, args, true).await
}

/// Title, must it fail, and how to start it with the given variant.
type Case = (&'static str, bool, fn(&'static Variant) -> tokio::task::JoinHandle<Result<String>>);

struct Variant {
    dir: &'static str,
    title: &'static str,
    args: &'static [&'static str],
}

const VARIANTS: &[Variant] = &[
    Variant { dir: "stage1", title: "Stage 1: AES-128-GCM, plain TCP to the backend", args: &[] },
    Variant { dir: "stage2-aes128", title: "Stage 2: TLS on both sides, AES-128-GCM", args: &["--backend-tls", "yes"] },
    Variant {
        dir: "stage2-aes256",
        title: "Stage 2: TLS on both sides, AES-256-GCM with SHA-384",
        args: &["--backend-tls", "yes", "--suite", "1302"],
    },
    Variant {
        dir: "stage2-chacha",
        title: "Stage 2: TLS on both sides, ChaCha20-Poly1305",
        args: &["--backend-tls", "yes", "--suite", "1303"],
    },
];

/// A hang is a failure. A failure also reports what the nonce audit says.
macro_rules! case {
    ($title:expr, $test:ident) => { case!($title, $test, false,) };
    ($title:expr, $test:ident, sabotage $arg:expr) => { case!($title, $test, true, "--sabotage", $arg) };
    ($title:expr, $test:ident, $must_fail:expr, $($arg:expr),*) => {
        ($title, $must_fail, |variant| tokio::spawn(async {
            let name = format!("{}/{}", variant.dir, concat!(stringify!($test) $(, $arg)*));
            let args = [variant.args, &[$($arg),*]].concat();
            let result = timeout(Duration::from_secs(60), $test(&name, &args)).await.unwrap_or(Err("timeout".into()));
            result.map_err(|e| match audit::check(&run_dir(&name)) {
                Err(audit) => format!("{e}; {audit}"),
                Ok(_) => e,
            })
        }))
    };
}

/// These wait more than they compute, so they run side by side.
const TOGETHER: &[Case] = &[
    case!(" 1 baseline without handoff", t01_baseline),
    case!(" 2 one connection, one handoff", t02_one_handoff),
    case!(" 4 idle connections", t04_idle),
    case!(" 4 stalled handshake", t04_stalled_handshake),
    case!(" 5 partial record", t05_partial_record),
    case!(" 6 unsent bytes", t06_unsent),
    case!(" 7 key updates from both sides", t07_key_updates),
    case!(" 7 key update reply hidden in rustls", t07_hidden_reply),
    case!(" 7 secret not found, not moved", t07_no_match),
    case!(" 8 half-close", t08_half_close),
    case!(" 9 killed before any message", t09_before_message),
    case!(" 9 killed when old is about to send", t09_before_send),
    case!(" 9 killed after receiving", t09_received),
    case!(" 9 killed before acknowledging", t09_before_ack),
    case!(" 9 killed at varying moments", t09_random_kill),
    case!("10 version mismatch", t10_version),
    case!("11 new connections", t11_new_connections),
    case!("12 openssl s_client", t12_openssl),
    case!("12 openssl s_client, key updates", t12_openssl_key_updates),
    case!(" a sabotage: wrong record counter", t02_one_handoff, sabotage "wrong-counter"),
    case!(" b sabotage: unsent bytes dropped", t06_unsent, sabotage "drop-unsent"),
    case!(" c sabotage: partial record dropped", t05_partial_record, sabotage "drop-partial"),
    case!(" d sabotage: old proxy keeps running too", t02_one_handoff, sabotage "keep-running"),
    case!(" e sabotage: hidden key update not flushed", t07_hidden_reply, sabotage "keep-key-update"),
];

/// Measured, so nothing else runs at the same time.
const ALONE: &[Case] = &[case!(" 3 100 connections, 20 replacements", t03_many)];

pub async fn run(filter: Option<String>) -> i32 {
    let filter = filter.unwrap_or_default();
    let wanted = |c: &&Case, v: &Variant| format!("{}: {}", v.dir, c.0).contains(&filter);
    let (mut failed, mut total) = (0, 0);
    let mut report = |title: &str, must_fail: bool, result: Result<String>| {
        let (ok, text) = match (result, must_fail) {
            (Ok(t), false) => (true, t),
            (Err(t), true) => (true, format!("failed, as it must: {t}")),
            (Ok(_), true) => (false, "passed although sabotaged".into()),
            (Err(t), false) => (false, t),
        };
        total += 1;
        failed += !ok as i32;
        println!("{}  {title}: {text}", if ok { "PASS" } else { "FAIL" });
    };
    for v in VARIANTS {
        println!("--- {}", v.title);
        let cases = TOGETHER.iter().filter(|c| wanted(c, v));
        let running: Vec<_> = cases.map(|(title, bad, start)| (title, bad, start(v))).collect();
        for (title, bad, test) in running {
            report(title, *bad, test.await.unwrap_or_else(|e| Err(e.to_string())));
        }
        for (title, bad, start) in ALONE.iter().filter(|c| wanted(c, v)) {
            report(title, *bad, start(v).await.unwrap_or_else(|e| Err(e.to_string())));
        }
    }
    println!("{total} checks, {failed} failed");
    (failed > 0 || total == 0) as i32
}
