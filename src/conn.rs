//! One proxied connection. All state lives in `Conn`; all I/O is try_read/try_write into
//! its buffers, so a task can stop at any await point without losing bytes.

use crate::audit;
use crate::record::{complete_record, suite, Direction, Received, Records, Result};
use rustls::{Connection, ConnectionTrafficSecrets, KeyLog};
use std::io::{ErrorKind, Read, Write};
use std::sync::{Arc, Mutex};
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::time::{sleep_until, Duration, Instant};

const IN_MAX: usize = 32 * 1024; // more than one full record
const OUT_HIGH: usize = 64 * 1024; // stop producing output above this
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How many KeyUpdates to follow when looking for the current secret.
pub const DERIVE_LIMIT: usize = 64;

/// Keeps CLIENT_TRAFFIC_SECRET_0 and SERVER_TRAFFIC_SECRET_0 of one connection.
#[derive(Debug, Default)]
pub struct Secrets(Mutex<[Vec<u8>; 2]>);

impl KeyLog for Secrets {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => self.0.lock().unwrap()[0] = secret.to_vec(),
            "SERVER_TRAFFIC_SECRET_0" => self.0.lock().unwrap()[1] = secret.to_vec(),
            _ => {}
        }
    }
}

pub enum Tls {
    Plain,
    Rustls(Box<Connection>, Arc<Secrets>),
    Raw(Records),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Fin {
    Open,
    /// Plain TCP only: shut down for writing once the output is flushed.
    Queued,
    /// close_notify is in the output, or FIN was sent.
    Done,
}

/// One socket of the proxy, with everything needed to continue it.
pub struct Leg {
    pub sock: TcpStream,
    pub tls: Tls,
    /// Read from the socket, not processed. May end in a partial record.
    pub input: Vec<u8>,
    /// Not yet written to the socket (ciphertext if TLS).
    pub output: Vec<u8>,
    /// The peer has finished sending: close_notify, or FIN on plain TCP.
    pub read_closed: bool,
    pub fin: Fin,
    eof: bool,
}

fn blocked<T>(r: std::io::Result<T>) -> Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
        Err(e) => Err(e.to_string()),
    }
}

impl Leg {
    pub fn new(sock: TcpStream, mut tls: Tls) -> Self {
        let _ = sock.set_nodelay(true);
        let mut output = vec![];
        if let Tls::Rustls(c, _) = &mut tls {
            drain_rustls(c, &mut output); // a ClientHello
        }
        Self { sock, tls, input: vec![], output, read_closed: false, fin: Fin::Open, eof: false }
    }

    pub fn handshaking(&self) -> bool {
        matches!(&self.tls, Tls::Rustls(c, _) if c.is_handshaking())
    }

    fn interest(&self) -> Option<Interest> {
        let read = !self.read_closed && !self.eof && self.input.len() < IN_MAX;
        match (read, !self.output.is_empty()) {
            (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            (false, false) => None,
        }
    }

    fn done(&self) -> bool {
        self.read_closed && self.fin == Fin::Done && self.output.is_empty()
    }

    fn fill(&mut self) -> Result<bool> {
        if self.read_closed || self.eof || self.input.len() >= IN_MAX {
            return Ok(false);
        }
        let mut buf = [0; IN_MAX];
        let room = IN_MAX - self.input.len();
        match blocked(self.sock.try_read(&mut buf[..room]))? {
            None => return Ok(false),
            Some(0) => self.eof = true,
            Some(n) => self.input.extend_from_slice(&buf[..n]),
        }
        Ok(true)
    }

    fn flush(&mut self) -> Result<bool> {
        if let (Tls::Raw(r), Fin::Open) = (&mut self.tls, self.fin) {
            // Bounded, so a peer that asks for updates but never reads cannot grow `output`.
            if r.owe_key_update && self.output.len() < OUT_HIGH {
                r.send_key_update(false, &mut self.output)?;
            }
        }
        let mut progress = false;
        while !self.output.is_empty() {
            let Some(n) = blocked(self.sock.try_write(&self.output))? else { break };
            self.output.drain(..n);
            progress = true;
        }
        if self.fin == Fin::Queued && self.output.is_empty() {
            shutdown_write(&self.sock)?;
            self.fin = Fin::Done;
        }
        Ok(progress)
    }

    /// Take one unit of input: a complete TLS record, or whatever arrived on plain TCP.
    /// Plaintext is appended to `plain`. None means more input is needed.
    fn receive(&mut self, plain: &mut Vec<u8>) -> Result<Option<Received>> {
        if self.read_closed {
            return Ok(None);
        }
        if let Tls::Plain = self.tls {
            if !self.input.is_empty() {
                plain.append(&mut self.input);
                return Ok(Some(Received::Data));
            }
            self.read_closed = self.eof;
            return Ok(self.eof.then_some(Received::CloseNotify));
        }
        let Some(len) = complete_record(&self.input)? else {
            return if self.eof { Err("TCP closed without close_notify".into()) } else { Ok(None) };
        };
        let received = match &mut self.tls {
            Tls::Plain => unreachable!(),
            Tls::Raw(r) => r.receive(&mut self.input[..len], plain)?,
            Tls::Rustls(c, _) => {
                let mut record = &self.input[..len];
                while !record.is_empty() {
                    c.read_tls(&mut record).map_err(|e| e.to_string())?;
                }
                let state = c.process_new_packets();
                drain_rustls(c, &mut self.output);
                let state = state.map_err(|e| e.to_string())?;
                let mut data = vec![0; state.plaintext_bytes_to_read()];
                c.reader().read_exact(&mut data).map_err(|e| e.to_string())?;
                plain.append(&mut data);
                if state.peer_has_closed() { Received::CloseNotify } else { Received::Data }
            }
        };
        self.input.drain(..len);
        self.read_closed = matches!(received, Received::CloseNotify);
        Ok(Some(received))
    }

    fn send(&mut self, data: &[u8]) -> Result<()> {
        match &mut self.tls {
            Tls::Plain => self.output.extend_from_slice(data),
            Tls::Raw(r) => r.send(data, &mut self.output)?,
            Tls::Rustls(c, _) => {
                let mut rest = data;
                while !rest.is_empty() {
                    let n = c.writer().write(rest).map_err(|e| e.to_string())?;
                    rest = &rest[n..];
                    drain_rustls(c, &mut self.output);
                }
            }
        }
        Ok(())
    }

    /// Our side has nothing more to send.
    fn finish(&mut self) {
        self.fin = Fin::Done;
        match &mut self.tls {
            Tls::Plain => self.fin = Fin::Queued,
            Tls::Raw(r) => r.send_alert(1, 0, &mut self.output),
            Tls::Rustls(c, _) => {
                c.send_close_notify();
                drain_rustls(c, &mut self.output);
            }
        }
    }

    fn rekey(&mut self) -> Result<()> {
        if self.fin != Fin::Open || self.handshaking() {
            return Ok(());
        }
        match &mut self.tls {
            Tls::Plain => {}
            Tls::Raw(r) => r.send_key_update(true, &mut self.output)?,
            Tls::Rustls(c, _) => {
                c.refresh_traffic_keys().map_err(|e| e.to_string())?;
                drain_rustls(c, &mut self.output);
            }
        }
        Ok(())
    }

    /// Replace rustls by our record code. Consumes the rustls connection, so an error
    /// here loses the connection. Does nothing on a plain or already converted leg.
    fn into_raw(mut self, flush_key_update: bool, derive_limit: usize) -> Result<Self> {
        let Tls::Rustls(mut c, secrets) = self.tls else {
            if let (Tls::Raw(r), Fin::Open) = (&mut self.tls, self.fin) {
                if r.owe_key_update {
                    r.send_key_update(false, &mut self.output)?;
                }
            }
            return Ok(self);
        };
        // When the peer asks for a KeyUpdate, rustls switches its sending key at once but
        // keeps the reply in a private queue until the next write. wants_write() does not
        // show it and extraction silently drops it. An empty write moves it to the output.
        if flush_key_update && self.fin == Fin::Open {
            let _ = c.writer().write(&[]).map_err(|e| e.to_string())?;
        }
        drain_rustls(&mut c, &mut self.output);
        let id = c.negotiated_cipher_suite().ok_or("no cipher suite")?.suite().into();
        let suite = suite(id).ok_or("unsupported cipher suite")?;
        let is_client = matches!(*c, Connection::Client(_));
        let extracted = c.dangerous_extract_secrets().map_err(|e| e.to_string())?;

        let direction = |(seq, keys), secret0: Vec<u8>| -> Result<Direction> {
            let (key, iv) = match keys {
                ConnectionTrafficSecrets::Aes128Gcm { key, iv }
                | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
                | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key, iv),
                _ => return Err("unknown kind of secret".into()),
            };
            match Direction::find(suite, secret0, key.as_ref(), iv.as_ref(), seq, derive_limit) {
                Some((d, updates)) => {
                    audit::event(format!("event=extracted updates={updates}"));
                    Ok(d)
                }
                None => Direction::new(suite, None, key.as_ref().into(), iv.as_ref().try_into().unwrap(), seq),
            }
        };
        let [client0, server0] = std::mem::take(&mut *secrets.0.lock().unwrap());
        let (tx0, rx0) = if is_client { (client0, server0) } else { (server0, client0) };
        let records = Records::new(direction(extracted.tx, tx0)?, direction(extracted.rx, rx0)?);
        audit::takeover(&records.tx);
        self.tls = Tls::Raw(records);
        Ok(self)
    }

    fn movable(&self) -> bool {
        match &self.tls {
            Tls::Plain => true,
            Tls::Rustls(..) => false,
            Tls::Raw(r) => r.tx.secret.is_some() && r.rx.secret.is_some(),
        }
    }
}

pub fn drain_rustls(c: &mut Connection, output: &mut Vec<u8>) {
    while c.wants_write() {
        c.write_tls(output).expect("writing to a Vec");
    }
}

/// Half-close by the owner of the socket. Never called on a socket we gave away: the
/// handoff consumes the `Leg`.
fn shutdown_write(sock: &TcpStream) -> Result<()> {
    use std::os::fd::AsRawFd;
    match nix::sys::socket::shutdown(sock.as_raw_fd(), nix::sys::socket::Shutdown::Write) {
        Ok(()) | Err(nix::errno::Errno::ENOTCONN) => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub enum Cmd {
    /// Return the connection from `run` as soon as its handshake is over.
    Stop,
    /// Start a KeyUpdate on the TLS legs.
    Rekey,
}

pub struct Conn {
    /// The client's TCP port. Only names the connection in the test logs.
    pub port: u16,
    pub client: Leg,
    pub backend: Leg,
}

impl Conn {
    pub fn handshaking(&self) -> bool {
        self.client.handshaking() || self.backend.handshaking()
    }

    pub fn into_raw(self, flush_key_update: bool, derive_limit: usize) -> Result<Self> {
        Ok(Self {
            port: self.port,
            client: self.client.into_raw(flush_key_update, derive_limit)?,
            backend: self.backend.into_raw(flush_key_update, derive_limit)?,
        })
    }

    pub fn movable(&self) -> bool {
        self.client.movable() && self.backend.movable()
    }

    /// Do all I/O that is possible right now, up to a limit so that commands get a turn.
    /// Returns true when the connection has ended cleanly.
    fn step(&mut self) -> Result<bool> {
        for _ in 0..8 {
            let mut progress = self.client.fill()? | self.backend.fill()?;
            progress |= pump(&mut self.client, &mut self.backend)?;
            progress |= pump(&mut self.backend, &mut self.client)?;
            progress |= self.client.flush()? | self.backend.flush()?;
            if !progress {
                break;
            }
        }
        Ok(self.client.done() && self.backend.done())
    }

    /// Proxy until the connection ends (None) or a Stop command arrives (Some).
    pub async fn run(mut self, cmds: &mut UnboundedReceiver<Cmd>, on_established: impl Fn()) -> Option<Self> {
        let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
        let (mut stopping, mut established) = (false, false);
        loop {
            match self.step() {
                Ok(false) => {}
                Ok(true) => {
                    audit::event(format!("event=closed port={}", self.port));
                    return None;
                }
                Err(e) => {
                    // rustls may have queued an alert that explains the error.
                    let _ = self.client.flush();
                    audit::event(format!("event=error port={} what={}", self.port, e.replace(' ', "_")));
                    return None;
                }
            }
            if !established && !self.handshaking() {
                established = true;
                on_established();
                if stopping {
                    return Some(self);
                }
            }
            let (ci, bi) = (self.client.interest(), self.backend.interest());
            tokio::select! {
                biased;
                cmd = cmds.recv(), if !stopping => match cmd {
                    Some(Cmd::Rekey) => { let _ = self.client.rekey().and_then(|_| self.backend.rekey()); }
                    Some(Cmd::Stop) | None if established => return Some(self),
                    Some(Cmd::Stop) | None => stopping = true,
                },
                _ = self.client.sock.ready(ci.unwrap_or(Interest::READABLE)), if ci.is_some() => {}
                _ = self.backend.sock.ready(bi.unwrap_or(Interest::READABLE)), if bi.is_some() => {}
                _ = sleep_until(deadline), if !established => {
                    audit::event(format!("event=error port={} what=handshake_timeout", self.port));
                    return None;
                }
            }
        }
    }
}

/// Move data one way, one record at a time, while the output has room.
fn pump(from: &mut Leg, to: &mut Leg) -> Result<bool> {
    let mut progress = false;
    let mut plain = Vec::new();
    while from.handshaking() || (!to.handshaking() && to.output.len() < OUT_HIGH) {
        plain.clear();
        match from.receive(&mut plain)? {
            None => break,
            Some(received) => {
                to.send(&plain)?;
                if let Received::CloseNotify = received {
                    to.finish();
                }
            }
        }
        progress = true;
    }
    Ok(progress)
}
