//! Can a proxy hand a live TLS connection to a new process with userspace TLS only?

mod audit;
mod certs;
mod conn;
#[cfg(test)]
mod facts;
mod handoff;
mod peer;
mod proxy;
mod record;
mod test;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

const USAGE: &str = "usage:
  tls-handoff test    [name-filter]
  tls-handoff backend --listen ADDR [--dir DIR]   (with --dir: TLS with the certificate there)
  tls-handoff proxy   --listen ADDR --backend ADDR --dir DIR --control SOCK [--takeover SOCK]
                      [--suite 1301|1302|1303] [--backend-tls yes]
  tls-handoff client  --proxy ADDR --dir DIR [--conns N] [--seconds N]";

struct Args(HashMap<String, String>);
impl Args {
    fn get<T: std::str::FromStr>(&self, name: &str) -> Option<T> {
        self.0.get(name).map(|v| v.parse().unwrap_or_else(|_| panic!("bad value for --{name}: {v}")))
    }
    fn need<T: std::str::FromStr>(&self, name: &str) -> T {
        self.get(name).unwrap_or_else(|| panic!("--{name} is missing\n{USAGE}"))
    }
}

fn main() {
    let mut argv = std::env::args().skip(1);
    let mode = argv.next().unwrap_or_default();
    let rest: Vec<String> = argv.collect();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    if mode == "test" {
        std::process::exit(runtime.block_on(test::run(rest.first().cloned())));
    }
    let args = Args(rest.chunks(2).map(|c| (c[0].trim_start_matches("--").into(), c.get(1).cloned().unwrap_or_default())).collect());
    let result = match &mode[..] {
        "proxy" => runtime.block_on(proxy::run(proxy_options(&args))),
        "backend" => runtime.block_on(async {
            let listener = tokio::net::TcpListener::bind(args.need::<String>("listen")).await.map_err(|e| e.to_string())?;
            let tls = args.get::<PathBuf>("dir").map(|dir| certs::server(&dir, &suites(&args)));
            peer::backend(listener, tls, Default::default(), || peer::Ctl::new(8192, Duration::from_millis(2))).await;
            Ok(())
        }),
        "client" => runtime.block_on(client(&args)),
        _ => Err(USAGE.into()),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

/// `--suite 1303`; all three if not given.
fn suites(args: &Args) -> Vec<u16> {
    let all = record::SUITES.iter().map(|s| s.id);
    args.get("suite").map_or(all.collect(), |s: String| vec![u16::from_str_radix(&s, 16).expect("--suite: hex number")])
}

fn proxy_options(args: &Args) -> proxy::Options {
    let dir: PathBuf = args.need("dir");
    audit::open(&dir);
    certs::create(&dir);
    proxy::Options {
        listen: args.need("listen"),
        backend: args.need("backend"),
        control: args.need("control"),
        takeover: args.get("takeover"),
        tls: certs::server(&dir, &suites(args)),
        backend_tls: args.get::<String>("backend-tls").map(|_| certs::client(&dir, &suites(args))),
        format_version: args.get("format-version").unwrap_or(handoff::VERSION),
        sabotage: args.get::<String>("sabotage").map(|s| match &s[..] {
            "wrong-counter" => handoff::Sabotage::WrongCounter,
            "drop-unsent" => handoff::Sabotage::DropUnsent,
            "drop-partial" => handoff::Sabotage::DropPartial,
            "keep-key-update" => handoff::Sabotage::KeepKeyUpdate,
            "keep-running" => handoff::Sabotage::KeepRunning,
            _ => panic!("unknown sabotage {s}"),
        }),
        die_at: args.get::<String>("die-at").map(|s| {
            let (at, n) = s.split_once(':').unwrap_or((&s, "1"));
            let n = n.parse().unwrap();
            match at {
                "listener" => proxy::DieAt::Listener,
                "listener-acked" => proxy::DieAt::ListenerAcked,
                "received" => proxy::DieAt::Received(n),
                "before-ack" => proxy::DieAt::BeforeAck(n),
                _ => panic!("unknown --die-at {s}"),
            }
        }),
        send_delay: Duration::from_millis(args.get("send-delay-ms").unwrap_or(0)),
        derive_limit: args.get("derive-limit").unwrap_or(conn::DERIVE_LIMIT),
    }
}

/// Standalone client: N connections for some seconds, then a clean close.
async fn client(args: &Args) -> Result<(), String> {
    use std::sync::atomic::Ordering::SeqCst;
    let config = certs::client(&args.need::<PathBuf>("dir"), &suites(args));
    let ctl = || peer::Ctl::new(8192, Duration::from_millis(2));
    let mut tasks = Vec::new();
    for id in 0..args.get("conns").unwrap_or(1) {
        let pair = peer::Pair { id, client: ctl(), backend: ctl() };
        tasks.push((pair.clone(), tokio::spawn(peer::client(args.need("proxy"), config.clone(), pair))));
    }
    tokio::time::sleep(Duration::from_secs(args.get("seconds").unwrap_or(10))).await;
    for (pair, task) in tasks {
        // The backend keeps sending, so this only checks what arrived until now.
        let error = pair.client.result.lock().unwrap().clone();
        let (sent, received) = (pair.client.sent.load(SeqCst), pair.client.received.load(SeqCst));
        println!("connection {}: sent {sent}, received {received}, {}", pair.id, if error.is_some() { "BROKEN" } else { "ok" });
        task.abort();
        error.unwrap_or(Ok(()))?;
    }
    Ok(())
}
