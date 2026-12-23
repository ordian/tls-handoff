//! Test traffic. Client and backend run the same loop: each sends its own endless stream
//! and checks every byte of the other one against its position. The client is plain
//! rustls, connects once and never reconnects.

use crate::conn::drain_rustls;
use rustls::Connection;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::{sleep_until, Duration, Instant};

type Result<T> = std::result::Result<T, String>;

/// Seeds with this bit give decimal digits, so s_client cannot take data for commands.
pub const DIGITS: u64 = 1 << 63;

/// The stream `seed` from position `pos` on. Not periodic, so any shift is noticed.
pub fn pattern(seed: u64, pos: u64, buf: &mut [u8]) {
    let mut word = 0;
    for (i, b) in buf.iter_mut().enumerate() {
        let p = pos + i as u64;
        if i == 0 || p.is_multiple_of(8) {
            // splitmix64
            let mut z = (seed ^ (p / 8).rotate_left(32)).wrapping_mul(0x9e3779b97f4a7c15).wrapping_add(p / 8);
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
            word = z ^ (z >> 31);
        }
        *b = (word >> (p % 8 * 8)) as u8;
        if seed & DIGITS != 0 {
            *b = b'0' + *b % 10;
        }
    }
}

pub fn up_seed(id: u64) -> u64 {
    id * 2
}
pub fn down_seed(id: u64) -> u64 {
    id * 2 + 1
}

/// Remote control and counters of one peer.
pub struct Ctl {
    pub sent: AtomicU64,
    pub received: AtomicU64,
    pub sending: AtomicBool,
    pub reading: AtomicBool,
    /// Half-close: stop sending for good, keep receiving.
    pub finish: AtomicBool,
    pub rekeys: AtomicU32,
    /// Send only this many bytes of the next TLS record, until set to None again.
    pub hold: Mutex<Option<usize>>,
    pub held: AtomicBool,
    pub result: Mutex<Option<Result<()>>>,
    /// The client's TCP port, to find the connection in the proxy events.
    pub port: AtomicU16,
    pub max_chunk: usize,
    pub gap: Duration,
    wake: Notify,
}

impl Ctl {
    pub fn new(max_chunk: usize, gap: Duration) -> Arc<Self> {
        Arc::new(Self {
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            sending: AtomicBool::new(true),
            reading: AtomicBool::new(true),
            finish: AtomicBool::new(false),
            rekeys: AtomicU32::new(0),
            hold: Mutex::new(None),
            held: AtomicBool::new(false),
            result: Mutex::new(None),
            port: AtomicU16::new(0),
            max_chunk,
            gap,
            wake: Notify::new(),
        })
    }

    /// Start a KeyUpdate and ask the other side for one.
    pub fn rekey(&self) {
        self.rekeys.fetch_add(1, SeqCst);
        self.wake.notify_one();
    }

    /// Change something and make the peer notice.
    pub fn set(&self, change: impl FnOnce(&Self)) {
        change(self);
        self.wake.notify_one();
    }
}

/// Both ends of one connection, as the test sees them.
#[derive(Clone)]
pub struct Pair {
    pub id: u64,
    pub client: Arc<Ctl>,
    pub backend: Arc<Ctl>,
}

pub type Registry = Arc<Mutex<HashMap<u64, Pair>>>;

struct Peer {
    sock: TcpStream,
    tls: Option<Connection>,
    out: Vec<u8>,
    ctl: Arc<Ctl>,
}

impl Peer {
    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        match &mut self.tls {
            None => self.out.extend_from_slice(data),
            Some(c) => {
                while !data.is_empty() {
                    let n = c.writer().write(data).map_err(|e| e.to_string())?;
                    data = &data[n..];
                    drain_rustls(c, &mut self.out);
                }
            }
        }
        Ok(())
    }

    fn drain_tls(&mut self) {
        if let Some(c) = &mut self.tls {
            drain_rustls(c, &mut self.out);
        }
    }

    /// Read once. None: nothing there. Some(true): the other side finished cleanly.
    fn read(&mut self, plain: &mut Vec<u8>) -> Result<Option<bool>> {
        let mut buf = [0; 16384];
        let n = match self.sock.try_read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(format!("read: {e}")),
        };
        let Some(c) = &mut self.tls else {
            plain.extend_from_slice(&buf[..n]);
            return Ok(Some(n == 0));
        };
        if n == 0 {
            return Err("connection closed without close_notify".into());
        }
        let mut data = &buf[..n];
        let mut closed = false;
        while !data.is_empty() && !closed {
            c.read_tls(&mut data).map_err(|e| e.to_string())?;
            let state = c.process_new_packets().map_err(|e| format!("TLS: {e}"))?;
            let start = plain.len();
            plain.resize(start + state.plaintext_bytes_to_read(), 0);
            c.reader().read_exact(&mut plain[start..]).map_err(|e| e.to_string())?;
            closed = state.peer_has_closed();
        }
        self.drain_tls();
        Ok(Some(closed))
    }

    async fn run(mut self, send_seed: u64, recv_seed: u64, early: Vec<u8>, mut peer_done: bool) -> Result<()> {
        let ctl = self.ctl.clone();
        let (mut finished, mut fin_sent) = (false, false);
        let mut hold_left: Option<usize> = None;
        let mut next_send = Instant::now();
        let mut rng = send_seed.wrapping_mul(0x9e3779b97f4a7c15) | 1;
        let mut expected = vec![0; early.len()];
        pattern(recv_seed, 0, &mut expected);
        if early != expected {
            return Err("wrong byte at the start of the stream".into());
        }
        ctl.received.store(early.len() as u64, SeqCst);
        let mut plain = early;
        loop {
            for _ in 0..8 {
                if peer_done || !ctl.reading.load(SeqCst) {
                    break;
                }
                plain.clear();
                let Some(closed) = self.read(&mut plain)? else { break };
                let pos = ctl.received.load(SeqCst);
                expected.resize(plain.len(), 0);
                pattern(recv_seed, pos, &mut expected);
                if let Some(i) = plain.iter().zip(&expected).position(|(a, b)| a != b) {
                    return Err(format!("wrong byte at stream position {}", pos + i as u64));
                }
                ctl.received.fetch_add(plain.len() as u64, SeqCst);
                peer_done = closed;
            }

            let ready = self.tls.as_ref().is_none_or(|c| !c.is_handshaking());
            if ready && !finished {
                for _ in 0..ctl.rekeys.swap(0, SeqCst) {
                    let c = self.tls.as_mut().ok_or("no TLS here")?;
                    c.refresh_traffic_keys().map_err(|e| e.to_string())?;
                    self.drain_tls();
                }
                let hold = *ctl.hold.lock().unwrap();
                if hold.is_none() {
                    hold_left = None;
                    ctl.held.store(false, SeqCst);
                }
                let start_hold = hold.is_some() && hold_left.is_none();
                let due = ctl.sending.load(SeqCst) && hold.is_none() && Instant::now() >= next_send;
                if (due && self.out.len() < 64 * 1024) || (start_hold && self.out.is_empty()) {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    let len = if start_hold { 3000 } else { 1 + rng as usize % ctl.max_chunk };
                    let mut chunk = vec![0; len];
                    pattern(send_seed, ctl.sent.load(SeqCst), &mut chunk);
                    self.write(&chunk)?;
                    ctl.sent.fetch_add(len as u64, SeqCst);
                    next_send = Instant::now() + ctl.gap;
                    if start_hold {
                        hold_left = hold;
                    }
                }
                if ctl.finish.load(SeqCst) && hold.is_none() {
                    finished = true;
                    if let Some(c) = &mut self.tls {
                        c.send_close_notify();
                        self.drain_tls();
                    }
                }
            }

            let mut writable = hold_left.unwrap_or(usize::MAX).min(self.out.len());
            while writable > 0 {
                match self.sock.try_write(&self.out[..writable]) {
                    Ok(n) => {
                        self.out.drain(..n);
                        writable -= n;
                        hold_left = hold_left.map(|h| h - n);
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e) => return Err(format!("write: {e}")),
                }
            }
            if hold_left == Some(0) {
                ctl.held.store(true, SeqCst);
            }
            if finished && !fin_sent && self.out.is_empty() {
                fin_sent = true;
                if self.tls.is_none() {
                    nix::sys::socket::shutdown(
                        std::os::fd::AsRawFd::as_raw_fd(&self.sock),
                        nix::sys::socket::Shutdown::Write,
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            if fin_sent && peer_done {
                return Ok(());
            }

            let read = !peer_done && ctl.reading.load(SeqCst);
            let interest = match (read, writable > 0) {
                (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
                (true, false) => Some(Interest::READABLE),
                (false, true) => Some(Interest::WRITABLE),
                (false, false) => None,
            };
            let timer = ready && !finished && ctl.sending.load(SeqCst) && self.out.len() < 64 * 1024;
            tokio::select! {
                _ = self.sock.ready(interest.unwrap_or(Interest::READABLE)), if interest.is_some() => {}
                _ = ctl.wake.notified() => {}
                _ = sleep_until(next_send), if timer && hold_left.is_none() => {}
            }
        }
    }
}

/// Connect once and run until both directions are closed.
pub async fn client(proxy: SocketAddr, config: Arc<rustls::ClientConfig>, pair: Pair) -> Result<()> {
    let ctl = pair.client.clone();
    let result = async {
        let sock = TcpStream::connect(proxy).await.map_err(|e| format!("connect: {e}"))?;
        let _ = sock.set_nodelay(true);
        ctl.port.store(sock.local_addr().map_or(0, |a| a.port()), SeqCst);
        let name = "localhost".try_into().unwrap();
        let tls = rustls::ClientConnection::new(config, name).map_err(|e| e.to_string())?;
        let mut peer = Peer { sock, tls: Some(tls.into()), out: vec![], ctl: ctl.clone() };
        peer.drain_tls();
        // Tells the backend which stream this is.
        peer.tls.as_mut().unwrap().writer().write_all(&pair.id.to_be_bytes()).map_err(|e| e.to_string())?;
        peer.run(up_seed(pair.id), down_seed(pair.id), vec![], false).await
    }
    .await;
    *ctl.result.lock().unwrap() = Some(result.clone());
    result
}

/// Accept forever. A connection names itself in its first 8 bytes and uses the controls
/// the test registered under that name, or default ones.
pub async fn backend(listener: TcpListener, tls: Option<Arc<rustls::ServerConfig>>, registry: Registry, default: fn() -> Arc<Ctl>) {
    while let Ok((sock, _)) = listener.accept().await {
        let (registry, tls) = (registry.clone(), tls.clone());
        tokio::spawn(async move {
            let _ = sock.set_nodelay(true);
            let tls = tls.map(|c| rustls::ServerConnection::new(c).expect("server config").into());
            let mut peer = Peer { sock, tls, out: vec![], ctl: default() };
            let mut early = Vec::new();
            let mut closed = false;
            while early.len() < 8 {
                let written = peer.sock.try_write(&peer.out).unwrap_or(0); // handshake, fits
                peer.out.drain(..written);
                if closed || peer.sock.readable().await.is_err() {
                    return;
                }
                match peer.read(&mut early) {
                    Ok(state) => closed = state == Some(true),
                    Err(_) => return,
                }
            }
            let id = early.drain(..8).collect::<Vec<_>>().try_into().unwrap();
            let id = u64::from_be_bytes(id);
            if let Some(pair) = registry.lock().unwrap().get(&id) {
                peer.ctl = pair.backend.clone();
            }
            let ctl = peer.ctl.clone();
            let result = peer.run(down_seed(id), up_seed(id), early, closed).await;
            *ctl.result.lock().unwrap() = Some(result);
        });
    }
}
