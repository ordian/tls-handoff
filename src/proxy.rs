//! The proxy process: accept, pump, take over from an old proxy, hand over to a new one.

use crate::audit::{self, event, now_ns};
use crate::conn::{Cmd, Conn, Leg, Secrets, Tls};
use crate::handoff::*;
use crate::record::Result;
use std::collections::HashMap;
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{block_in_place, JoinHandle};
use tokio::time::{sleep, timeout, Duration, Instant};

const ACK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a handoff waits for connections still in their handshake.
const HANDSHAKE_WAIT: Duration = Duration::from_secs(3);

/// Where a new proxy kills itself, for the crash tests.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DieAt {
    Listener,
    ListenerAcked,
    Received(u32),
    BeforeAck(u32),
}

pub struct Options {
    pub listen: SocketAddr,
    pub backend: SocketAddr,
    /// Where this proxy waits for its successor.
    pub control: PathBuf,
    /// Control socket of the proxy to take over from.
    pub takeover: Option<PathBuf>,
    pub tls: Arc<rustls::ServerConfig>,
    /// Speak TLS to the backend too.
    pub backend_tls: Option<Arc<rustls::ClientConfig>>,
    // Test-only from here on.
    pub format_version: u32,
    pub sabotage: Option<Sabotage>,
    pub die_at: Option<DieAt>,
    pub send_delay: Duration,
    pub derive_limit: usize,
}

struct Handle {
    cmds: mpsc::UnboundedSender<Cmd>,
    task: JoinHandle<Option<Conn>>,
    established: Arc<AtomicBool>,
    movable: bool,
}

pub struct Proxy {
    opt: Options,
    conns: Mutex<HashMap<u64, Handle>>,
    next_id: Mutex<u64>,
    accepting: Mutex<Option<(oneshot::Sender<()>, JoinHandle<()>)>>,
}

fn die_if(hit: bool) {
    if hit {
        let _ = nix::sys::signal::raise(nix::sys::signal::Signal::SIGKILL);
    }
}

impl Proxy {
    /// Run a connection as a task that is registered before it does anything.
    fn spawn(self: &Arc<Self>, movable: bool, conn: impl std::future::Future<Output = Result<Conn>> + Send + 'static) {
        let id = {
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            *next
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let established = Arc::new(AtomicBool::new(false));
        let (me, flag) = (self.clone(), established.clone());
        // The lock makes the task wait with removing itself until it is in the map.
        let mut conns = self.conns.lock().unwrap();
        let task = tokio::spawn(async move {
            let stopped = match conn.await {
                Ok(conn) => conn.run(&mut rx, || flag.store(true, SeqCst)).await,
                Err(e) => {
                    event(format!("event=error port=0 what={}", e.replace(' ', "_")));
                    None
                }
            };
            me.conns.lock().unwrap().remove(&id);
            stopped
        });
        conns.insert(id, Handle { cmds: tx, task, established, movable });
    }

    fn start_accepting(self: &Arc<Self>, listener: &TcpListener) -> Result<()> {
        let listener = listener.try_clone().and_then(tokio::net::TcpListener::from_std).map_err(|e| e.to_string())?;
        let (stop, mut stopped) = oneshot::channel();
        let me = self.clone();
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! { a = listener.accept() => a, _ = &mut stopped => return };
                let Ok((client, addr)) = accepted else {
                    sleep(Duration::from_millis(10)).await;
                    continue;
                };
                let proxy = me.clone();
                me.spawn(true, async move { proxy.connect(client, addr.port()).await });
            }
        });
        *self.accepting.lock().unwrap() = Some((stop, task));
        Ok(())
    }

    async fn stop_accepting(&self) {
        let accepting = self.accepting.lock().unwrap().take();
        if let Some((stop, task)) = accepting {
            let _ = stop.send(());
            let _ = task.await;
        }
    }

    async fn connect(&self, client: TcpStream, port: u16) -> Result<Conn> {
        let backend = TcpStream::connect(self.opt.backend).await.map_err(|e| format!("backend: {e}"))?;
        let secrets = Arc::new(Secrets::default());
        let mut config = (*self.opt.tls).clone();
        config.key_log = secrets.clone();
        let tls = rustls::ServerConnection::new(Arc::new(config)).map_err(|e| e.to_string())?;
        let client = Leg::new(client, Tls::Rustls(Box::new(tls.into()), secrets));
        let backend_tls = match &self.opt.backend_tls {
            None => Tls::Plain,
            Some(config) => {
                let secrets = Arc::new(Secrets::default());
                let mut config = (**config).clone();
                config.key_log = secrets.clone();
                let name = "localhost".try_into().unwrap();
                let tls = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
                Tls::Rustls(Box::new(tls.into()), secrets)
            }
        };
        Ok(Conn { port, client, backend: Leg::new(backend, backend_tls) })
    }

    // ---- old side ----

    /// Give everything to the new proxy. On an error this process keeps what it still
    /// owns and goes on accepting. Ok means the new proxy has the listener.
    async fn hand_over(self: &Arc<Self>, sock: &UnixStream, listener: &TcpListener) -> Result<()> {
        let peer = block_in_place(|| recv_frame(sock))?;
        let version = self.opt.format_version.to_le_bytes();
        block_in_place(|| send_frame(sock, HELLO, &version, &[]))?;
        if (peer.0, &peer.1[..]) != (HELLO, &version[..]) {
            return Err("version mismatch".into());
        }
        self.stop_accepting().await;
        block_in_place(|| send_frame(sock, LISTENER, &[], &[listener.as_raw_fd()]))?;
        block_in_place(|| expect_ack(sock))?;

        let deadline = Instant::now() + HANDSHAKE_WAIT;
        loop {
            // One connection at a time, so each is paused only for its own transfer.
            let (next, waiting) = {
                let mut conns = self.conns.lock().unwrap();
                let id = conns.iter().find(|(_, h)| h.movable && h.established.load(SeqCst)).map(|(id, _)| *id);
                (id.and_then(|id| conns.remove(&id)), conns.values().any(|h| h.movable))
            };
            match next {
                Some(handle) => self.hand_over_conn(sock, handle).await?,
                None if waiting && Instant::now() < deadline => sleep(Duration::from_millis(1)).await,
                None => break,
            }
        }
        block_in_place(|| send_frame(sock, DONE, &[], &[]))?;
        block_in_place(|| expect_ack(sock))
    }

    async fn hand_over_conn(self: &Arc<Self>, sock: &UnixStream, handle: Handle) -> Result<()> {
        let frozen_at = now_ns();
        let _ = handle.cmds.send(Cmd::Stop);
        let Ok(Some(conn)) = handle.task.await else { return Ok(()) }; // ended by itself
        let port = conn.port;
        let sabotage = self.opt.sabotage;
        let conn = match conn.into_raw(sabotage != Some(Sabotage::KeepKeyUpdate), self.opt.derive_limit) {
            Ok(conn) => conn,
            Err(e) => {
                event(format!("event=error port={port} what=extract:{}", e.replace(' ', "_")));
                return Ok(());
            }
        };
        if !conn.movable() {
            event(format!("event=kept port={port} why=no_secret"));
            self.spawn(false, async { Ok(conn) });
            return Ok(());
        }
        event(format!(
            "event=frozen port={port} client_in={} client_out={} backend_in={} backend_out={}",
            conn.client.input.len(), conn.client.output.len(), conn.backend.input.len(), conn.backend.output.len(),
        ));
        if !self.opt.send_delay.is_zero() {
            sleep(self.opt.send_delay).await;
        }
        let message = encode(&conn, frozen_at, sabotage);
        if sabotage == Some(Sabotage::KeepRunning) {
            let copies = [&conn.client, &conn.backend].map(|l| l.sock.as_fd().try_clone_to_owned().unwrap());
            let (copy, _) = decode(&message, copies.into())?;
            self.spawn(false, async { Ok(copy) });
        }
        let fds = [conn.client.sock.as_raw_fd(), conn.backend.sock.as_raw_fd()];
        match block_in_place(|| send_frame(sock, CONN, &message, &fds)) {
            Err(e @ SendError::NothingSent(_)) => {
                event(format!("event=kept port={port} why=not_sent"));
                self.spawn(true, async { Ok(conn) });
                Err(e.into())
            }
            sent => {
                // The new process may own the connection from here on. `retire` leaves us
                // only descriptors, and all we can do with those is close them.
                let fds = retire(conn);
                let result = sent.map_err(String::from).and_then(|_| block_in_place(|| expect_ack(sock)));
                drop(fds);
                event(format!("event=gone port={port} acked={}", result.is_ok()));
                result
            }
        }
    }

    // ---- new side ----

    /// Receive the listener and all connections. Runs on a blocking thread.
    fn take_over(self: &Arc<Self>, path: &PathBuf) -> Result<TcpListener> {
        let die = |at| die_if(self.opt.die_at == Some(at));
        let sock = UnixStream::connect(path).map_err(|e| e.to_string())?;
        let version = self.opt.format_version.to_le_bytes();
        let ack = || send_frame(&sock, ACK, &[], &[]);
        send_frame(&sock, HELLO, &version, &[])?;
        let hello = recv_frame(&sock)?;
        if (hello.0, &hello.1[..]) != (HELLO, &version[..]) {
            return Err("version mismatch".into());
        }
        let mut listener = None;
        let mut count = 0;
        loop {
            // If the old proxy disappears, keep everything received so far.
            let (typ, payload, mut fds) = match recv_frame(&sock) {
                Ok(frame) => frame,
                Err(e) => return listener.ok_or(e),
            };
            match typ {
                LISTENER => {
                    die(DieAt::Listener);
                    let l = TcpListener::from(fds.pop().ok_or("LISTENER without a descriptor")?);
                    self.start_accepting(&l)?;
                    listener = Some(l);
                    let _ = ack();
                    die(DieAt::ListenerAcked);
                }
                CONN => {
                    count += 1;
                    die(DieAt::Received(count));
                    match decode(&payload, fds) {
                        Ok((conn, frozen_at)) => {
                            die(DieAt::BeforeAck(count));
                            // We own it whether or not the ACK arrives: the old proxy never resumes.
                            let _ = ack();
                            self.resume(conn, frozen_at, payload.len());
                        }
                        Err(e) => {
                            event(format!("event=error port=0 what=decode:{}", e.replace(' ', "_")));
                            let _ = ack();
                        }
                    }
                }
                DONE => {
                    let _ = ack();
                    return listener.ok_or("DONE without a listener".into());
                }
                t => return Err(format!("unknown frame {t}")),
            }
        }
    }

    fn resume(self: &Arc<Self>, conn: Conn, frozen_at: u64, message_len: usize) {
        self.spawn(true, async move {
            event(format!("event=resumed port={} message={message_len} pause_ns={}", conn.port, now_ns() - frozen_at));
            Ok(conn)
        });
    }
}

/// Take the connection apart. Leaves the epoll set (a socket stays registered as long as
/// any process holds it) and does not shut anything down.
fn retire(conn: Conn) -> [OwnedFd; 2] {
    [conn.client, conn.backend].map(|leg| {
        if let Tls::Raw(r) = &leg.tls {
            audit::release(&r.tx);
        }
        leg.sock.into_std().expect("deregister socket").into()
    })
}

pub async fn run(opt: Options) -> Result<()> {
    let control = UnixListener::bind(&opt.control).map_err(|e| format!("{}: {e}", opt.control.display()))?;
    let (listen, takeover) = (opt.listen, opt.takeover.clone());
    let me = Arc::new(Proxy { opt, conns: Default::default(), next_id: Default::default(), accepting: Default::default() });

    let mut usr1 = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1()).unwrap();
    let proxy = me.clone();
    tokio::spawn(async move {
        while usr1.recv().await.is_some() {
            proxy.conns.lock().unwrap().values().for_each(|h| drop(h.cmds.send(Cmd::Rekey)));
        }
    });

    let listener = match takeover {
        Some(path) => {
            let proxy = me.clone();
            tokio::task::spawn_blocking(move || proxy.take_over(&path)).await.map_err(|e| e.to_string())??
        }
        None => {
            // tokio's bind sets SO_REUSEADDR.
            let l = tokio::net::TcpListener::bind(listen).await.and_then(|l| l.into_std()).map_err(|e| e.to_string())?;
            me.start_accepting(&l)?;
            l
        }
    };
    event(format!("event=ready addr={}", listener.local_addr().unwrap()));

    control.set_nonblocking(true).map_err(|e| e.to_string())?;
    let control = tokio::net::UnixListener::from_std(control).map_err(|e| e.to_string())?;
    loop {
        let (sock, _) = control.accept().await.map_err(|e| e.to_string())?;
        let sock = sock.into_std().map_err(|e| e.to_string())?;
        let configured = sock.set_nonblocking(false).and(sock.set_read_timeout(Some(ACK_TIMEOUT)));
        configured.and(sock.set_write_timeout(Some(ACK_TIMEOUT))).map_err(|e| e.to_string())?;
        match me.hand_over(&sock, &listener).await {
            Ok(()) => break,
            Err(e) => {
                event(format!("event=handover_failed what={}", e.replace(' ', "_")));
                if me.accepting.lock().unwrap().is_none() {
                    me.start_accepting(&listener)?;
                }
            }
        }
    }
    drop(listener);
    // Connections that could not be moved finish here.
    while !me.conns.lock().unwrap().is_empty() {
        let _ = timeout(Duration::from_millis(20), std::future::pending::<()>()).await;
    }
    event("event=exit".into());
    Ok(())
}
