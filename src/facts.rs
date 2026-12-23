//! What rustls really does on extraction. These are the reasons for some code in conn.rs.

use crate::certs;
use rustls::{ClientConnection, ServerConnection};
use std::io::{Read, Write};

fn move_tls(from: &mut Vec<u8>, to: &mut impl FnMut(&mut &[u8]) -> usize) {
    let data = std::mem::take(from);
    let mut data = &data[..];
    while !data.is_empty() {
        to(&mut data);
    }
}

/// A client and server after the handshake, with nothing in flight.
fn connected(name: &str) -> (ClientConnection, ServerConnection) {
    let dir = std::env::temp_dir().join(format!("tls-handoff-facts-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    certs::create(&dir);
    let mut c = ClientConnection::new(certs::client(&dir, &[0x1301]), "localhost".try_into().unwrap()).unwrap();
    let mut s = ServerConnection::new(certs::server(&dir, &[0x1301])).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    while c.is_handshaking() || s.is_handshaking() || c.wants_write() || s.wants_write() {
        exchange(&mut c, &mut s);
    }
    (c, s)
}

fn exchange(c: &mut ClientConnection, s: &mut ServerConnection) {
    let mut wire = Vec::new();
    while c.wants_write() {
        c.write_tls(&mut wire).unwrap();
    }
    move_tls(&mut wire, &mut |d| s.read_tls(d).unwrap());
    s.process_new_packets().unwrap();
    while s.wants_write() {
        s.write_tls(&mut wire).unwrap();
    }
    move_tls(&mut wire, &mut |d| c.read_tls(d).unwrap());
    c.process_new_packets().unwrap();
}

#[test]
fn extraction_silently_drops_a_partial_record() {
    let (mut c, mut s) = connected("partial");
    c.writer().write_all(b"hello").unwrap();
    let mut wire = Vec::new();
    c.write_tls(&mut wire).unwrap();
    s.read_tls(&mut &wire[..10]).unwrap();
    s.process_new_packets().unwrap();
    // No error, and nothing in the result tells about the 10 bytes.
    let secrets = s.dangerous_extract_secrets().unwrap();
    assert_eq!(secrets.rx.0, 0);
}

#[test]
fn extraction_silently_drops_unread_plaintext() {
    let (mut c, mut s) = connected("plaintext");
    c.writer().write_all(b"hello").unwrap();
    exchange(&mut c, &mut s);
    // The counter says the record was received, but its data is gone.
    assert_eq!(s.dangerous_extract_secrets().unwrap().rx.0, 1);
}

#[test]
fn extraction_refuses_unsent_tls_data() {
    let (_, mut s) = connected("unsent");
    s.writer().write_all(b"hello").unwrap();
    assert!(s.dangerous_extract_secrets().is_err());
}

#[test]
fn extraction_silently_drops_a_key_update_reply() {
    // Without the flush: wants_write() is false, extraction succeeds, and the server's
    // key has moved on although the client was never told.
    let (mut c, mut s) = connected("reply-lost");
    c.refresh_traffic_keys().unwrap();
    exchange(&mut c, &mut s);
    assert!(!s.wants_write());
    assert_eq!(s.dangerous_extract_secrets().unwrap().tx.0, 0); // counter of the next key

    // With an empty write first, the reply comes out and the client can follow.
    let (mut c, mut s) = connected("reply-kept");
    c.refresh_traffic_keys().unwrap();
    exchange(&mut c, &mut s);
    assert_eq!(s.writer().write(&[]).unwrap(), 0);
    assert!(s.wants_write());
    exchange(&mut c, &mut s);
    s.writer().write_all(b"still works").unwrap();
    exchange(&mut c, &mut s);
    let mut buf = [0; 11];
    c.reader().read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"still works");
}

/// Only matters where the proxy is the TLS client: a server may split a session ticket
/// over several records. Giving rustls whole records does not help then, because it
/// holds an incomplete handshake message, and extraction drops that as well.
#[test]
fn extraction_silently_drops_half_a_session_ticket() {
    let dir = std::env::temp_dir().join(format!("tls-handoff-facts-ticket-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    certs::create(&dir);
    let mut server = (*certs::server(&dir, &[0x1301])).clone();
    server.max_fragment_size = Some(64);
    let mut c = ClientConnection::new(certs::client(&dir, &[0x1301]), "localhost".try_into().unwrap()).unwrap();
    let mut s = ServerConnection::new(std::sync::Arc::new(server)).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let mut wire = Vec::new();
    while c.is_handshaking() {
        exchange(&mut c, &mut s);
    }
    while c.wants_write() {
        c.write_tls(&mut wire).unwrap();
    }
    move_tls(&mut wire, &mut |d| s.read_tls(d).unwrap());
    s.process_new_packets().unwrap();
    while s.wants_write() {
        s.write_tls(&mut wire).unwrap();
    }
    // The first record is complete, the ticket in it is not.
    let first = crate::record::complete_record(&wire).unwrap().unwrap();
    assert!(first < wire.len());
    c.read_tls(&mut &wire[..first]).unwrap();
    c.process_new_packets().unwrap();
    assert_eq!(c.dangerous_extract_secrets().unwrap().rx.0, 1);
}
