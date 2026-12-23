//! The Unix socket protocol between the old and the new proxy.
//! Frame: type (1 byte), payload length (4), payload. File descriptors travel with the
//! first byte. Every frame from the old proxy is answered by ACK.

use crate::conn::{Conn, Fin, Leg, Tls};
use crate::record::{suite, Direction, Records, Result};
use nix::sys::socket::{recvmsg, sendmsg, ControlMessage, ControlMessageOwned, MsgFlags, UnixAddr};
use std::io::{IoSlice, IoSliceMut, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

pub const VERSION: u32 = 1;
pub const HELLO: u8 = 1;
pub const LISTENER: u8 = 2;
pub const CONN: u8 = 3;
pub const DONE: u8 = 4;
pub const ACK: u8 = 5;

#[derive(Debug)]
pub enum SendError {
    /// The kernel took no byte: the peer cannot have seen anything.
    NothingSent(String),
    /// Some bytes may have reached the peer.
    MaybeSent(String),
}

impl From<SendError> for String {
    fn from(e: SendError) -> String {
        match e {
            SendError::NothingSent(e) => format!("nothing sent: {e}"),
            SendError::MaybeSent(e) => format!("partly sent: {e}"),
        }
    }
}

pub fn send_frame(sock: &UnixStream, typ: u8, payload: &[u8], fds: &[RawFd]) -> std::result::Result<(), SendError> {
    let mut frame = vec![typ];
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(payload);
    let rights = [ControlMessage::ScmRights(fds)];
    let cmsgs = if fds.is_empty() { &[][..] } else { &rights[..] };
    // On a stream socket, sendmsg fails only if it queued nothing. Otherwise it returns a count.
    let n = sendmsg::<UnixAddr>(sock.as_raw_fd(), &[IoSlice::new(&frame)], cmsgs, MsgFlags::MSG_NOSIGNAL, None)
        .map_err(|e| SendError::NothingSent(e.to_string()))?;
    (&*sock).write_all(&frame[n..]).map_err(|e| SendError::MaybeSent(e.to_string()))
}

pub fn recv_frame(sock: &UnixStream) -> Result<(u8, Vec<u8>, Vec<OwnedFd>)> {
    let mut header = [0; 5];
    let mut space = nix::cmsg_space!([RawFd; 2]);
    let mut fds = Vec::new();
    let n = {
        let mut iov = [IoSliceMut::new(&mut header)];
        let msg = recvmsg::<UnixAddr>(sock.as_raw_fd(), &mut iov, Some(&mut space), MsgFlags::MSG_CMSG_CLOEXEC)
            .map_err(|e| format!("recvmsg: {e}"))?;
        for c in msg.cmsgs().map_err(|e| e.to_string())? {
            if let ControlMessageOwned::ScmRights(raw) = c {
                // SAFETY: the kernel just created these descriptors for us.
                fds.extend(raw.into_iter().map(|fd| unsafe { OwnedFd::from_raw_fd(fd) }));
            }
        }
        msg.bytes
    };
    if n == 0 {
        return Err("peer closed the handoff socket".into());
    }
    let mut s = sock;
    s.read_exact(&mut header[n..]).map_err(|e| e.to_string())?;
    let mut payload = vec![0; u32::from_le_bytes(header[1..].try_into().unwrap()) as usize];
    s.read_exact(&mut payload).map_err(|e| e.to_string())?;
    Ok((header[0], payload, fds))
}

pub fn expect_ack(sock: &UnixStream) -> Result<()> {
    match recv_frame(sock)? {
        (ACK, ..) => Ok(()),
        (t, ..) => Err(format!("expected ACK, got frame {t}")),
    }
}

/// Deliberate mistakes, to check that the tests can fail.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Sabotage {
    /// Send a record counter that is one too high.
    WrongCounter,
    /// Forget the bytes not yet sent to the client and the backend.
    DropUnsent,
    /// Forget unprocessed input, including a partial record.
    DropPartial,
    /// Do not flush the KeyUpdate that rustls hides.
    KeepKeyUpdate,
    /// Break the ownership rule: go on using the connection after sending it.
    KeepRunning,
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or("handoff message too short")?;
        self.0 = tail;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn bytes(&mut self) -> Result<Vec<u8>> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        Ok(self.take(n)?.to_vec())
    }
}

fn encode_leg(leg: &Leg, sabotage: Option<Sabotage>, out: &mut Vec<u8>) {
    match &leg.tls {
        Tls::Plain => out.extend_from_slice(&0u16.to_le_bytes()),
        Tls::Rustls(..) => unreachable!("converted before the handoff"),
        Tls::Raw(r) => {
            out.extend_from_slice(&r.suite_id().to_le_bytes());
            for d in [&r.tx, &r.rx] {
                let seq = d.seq + (sabotage == Some(Sabotage::WrongCounter)) as u64;
                out.extend_from_slice(&seq.to_le_bytes());
                put(out, d.secret.as_ref().expect("movable"));
                put(out, &d.key);
                put(out, &d.iv);
            }
            put(out, &r.handshake);
        }
    }
    put(out, if sabotage == Some(Sabotage::DropPartial) { &[] } else { &leg.input });
    put(out, if sabotage == Some(Sabotage::DropUnsent) { &[] } else { &leg.output });
    out.push(leg.read_closed as u8);
    out.push(match leg.fin {
        Fin::Open => 0,
        Fin::Queued => 1,
        Fin::Done => 2,
    });
}

fn decode_leg(r: &mut Reader, fd: OwnedFd) -> Result<Leg> {
    let tls = match r.u16()? {
        0 => Tls::Plain,
        id => {
            let suite = suite(id).ok_or("unknown cipher suite")?;
            let mut direction = || -> Result<Direction> {
                let (seq, secret, key, iv) = (r.u64()?, r.bytes()?, r.bytes()?, r.bytes()?);
                let found = Direction::find(suite, secret, &key, &iv, seq, 0);
                Ok(found.ok_or("key does not belong to secret")?.0)
            };
            let mut records = Records::new(direction()?, direction()?);
            records.handshake = r.bytes()?;
            Tls::Raw(records)
        }
    };
    let sock = tokio::net::TcpStream::from_std(std::net::TcpStream::from(fd)).map_err(|e| e.to_string())?;
    let mut leg = Leg::new(sock, tls);
    leg.input = r.bytes()?;
    leg.output = r.bytes()?;
    leg.read_closed = r.u8()? != 0;
    leg.fin = match r.u8()? {
        0 => Fin::Open,
        1 => Fin::Queued,
        _ => Fin::Done,
    };
    Ok(leg)
}

/// The whole connection as one message. `frozen_at` only serves the pause measurement.
pub fn encode(conn: &Conn, frozen_at: u64, sabotage: Option<Sabotage>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&conn.port.to_le_bytes());
    out.extend_from_slice(&frozen_at.to_le_bytes());
    encode_leg(&conn.client, sabotage, &mut out);
    encode_leg(&conn.backend, sabotage, &mut out);
    out
}

pub fn decode(message: &[u8], fds: Vec<OwnedFd>) -> Result<(Conn, u64)> {
    let [client, backend]: [OwnedFd; 2] = fds.try_into().map_err(|_| "expected two descriptors")?;
    let mut r = Reader(message);
    let (port, frozen_at) = (r.u16()?, r.u64()?);
    let conn = Conn { port, client: decode_leg(&mut r, client)?, backend: decode_leg(&mut r, backend)? };
    Ok((conn, frozen_at))
}
