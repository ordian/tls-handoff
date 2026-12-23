//! TLS 1.3 record protection (RFC 8446 sections 5 and 7), just enough to carry on a
//! connection after its handshake: seal, open, KeyUpdate, alerts. No handshake code.

use crate::audit;
use ring::{aead, hkdf};

pub const APPDATA: u8 = 23;
const HANDSHAKE: u8 = 22;
const ALERT: u8 = 21;
const MAX_PLAIN: usize = 16384;
pub const HEADER: usize = 5;

pub type Result<T> = std::result::Result<T, String>;

pub struct Suite {
    pub id: u16,
    aead: &'static aead::Algorithm,
    hkdf: hkdf::Algorithm,
    hash_len: usize,
    /// Move to the next key after this many records (AES-GCM limit is about 2^24.5).
    rekey_after: u64,
}

pub static SUITES: [Suite; 3] = [
    Suite { id: 0x1301, aead: &aead::AES_128_GCM, hkdf: hkdf::HKDF_SHA256, hash_len: 32, rekey_after: 1 << 23 },
    Suite { id: 0x1302, aead: &aead::AES_256_GCM, hkdf: hkdf::HKDF_SHA384, hash_len: 48, rekey_after: 1 << 23 },
    Suite { id: 0x1303, aead: &aead::CHACHA20_POLY1305, hkdf: hkdf::HKDF_SHA256, hash_len: 32, rekey_after: u64::MAX },
];

pub fn suite(id: u16) -> Option<&'static Suite> {
    SUITES.iter().find(|s| s.id == id)
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-Expand-Label with an empty context (RFC 8446 section 7.1).
fn expand_label(suite: &Suite, secret: &[u8], label: &str, len: usize) -> Vec<u8> {
    let label = [b"tls13 ", label.as_bytes()].concat();
    let info = [&(len as u16).to_be_bytes()[..], &[label.len() as u8], &label, &[0]].concat();
    let mut out = vec![0; len];
    let prk = hkdf::Prk::new_less_safe(suite.hkdf, secret);
    prk.expand(&[&info], Len(len)).and_then(|okm| okm.fill(&mut out)).expect("valid HKDF length");
    out
}

/// Keys and record counter for one direction.
pub struct Direction {
    suite: &'static Suite,
    /// Current traffic secret. None if we could not match it to the key: then the
    /// connection works, but cannot follow a KeyUpdate and must not be moved.
    pub secret: Option<Vec<u8>>,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
    pub seq: u64,
    cipher: aead::LessSafeKey,
}

impl Direction {
    pub fn new(suite: &'static Suite, secret: Option<Vec<u8>>, key: Vec<u8>, iv: [u8; 12], seq: u64) -> Result<Self> {
        let cipher = aead::UnboundKey::new(suite.aead, &key).map_err(|_| "bad key length")?;
        Ok(Self { suite, secret, key, iv, seq, cipher: aead::LessSafeKey::new(cipher) })
    }

    pub fn from_secret(suite: &'static Suite, secret: Vec<u8>) -> Self {
        let key = expand_label(suite, &secret, "key", suite.aead.key_len());
        let iv = expand_label(suite, &secret, "iv", 12).try_into().unwrap();
        Self::new(suite, Some(secret), key, iv, 0).unwrap()
    }

    /// The direction after one KeyUpdate: next secret, new key and IV, counter back to 0.
    pub fn next(&self) -> Result<Self> {
        let secret = self.secret.as_ref().ok_or("KeyUpdate, but the traffic secret is unknown")?;
        Ok(Self::from_secret(self.suite, expand_label(self.suite, secret, "traffic upd", self.suite.hash_len)))
    }

    /// Follow KeyUpdates from secret 0 until the derived key and IV are the given ones.
    /// Also returns how many there were.
    pub fn find(suite: &'static Suite, secret0: Vec<u8>, key: &[u8], iv: &[u8], seq: u64, limit: usize) -> Option<(Self, usize)> {
        let mut dir = Self::from_secret(suite, secret0);
        for updates in 0..=limit {
            if dir.key == key && dir.iv == iv {
                dir.seq = seq;
                return Some((dir, updates));
            }
            dir = dir.next().ok()?;
        }
        None
    }

    /// IV XOR counter. Takes the counter, so each value is used at most once.
    fn nonce(&mut self) -> aead::Nonce {
        let mut nonce = self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        self.seq = self.seq.checked_add(1).expect("record counter overflow");
        aead::Nonce::assume_unique_for_key(nonce)
    }

    fn seal(&mut self, typ: u8, data: &[u8], out: &mut Vec<u8>) {
        assert!(data.len() <= MAX_PLAIN);
        audit::seal(self);
        let len = (data.len() + 1 + self.suite.aead.tag_len()) as u16;
        let header = [APPDATA, 3, 3, (len >> 8) as u8, len as u8];
        let start = out.len() + HEADER;
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.push(typ);
        let nonce = self.nonce();
        let tag = self.cipher.seal_in_place_separate_tag(nonce, aead::Aad::from(header), &mut out[start..]);
        out.extend_from_slice(tag.expect("seal").as_ref());
    }

    /// Decrypt one complete record in place. Returns the real content type and the data.
    fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<(u8, &'a [u8])> {
        let (header, body) = record.split_at_mut(HEADER);
        if header[0] != APPDATA {
            return Err(format!("unexpected outer record type {}", header[0]));
        }
        let aad = aead::Aad::from(<[u8; HEADER]>::try_from(&*header).unwrap());
        let nonce = self.nonce();
        let plain = self.cipher.open_in_place(nonce, aad, body).map_err(|_| "cannot decrypt record (bad_record_mac)")?;
        let end = plain.iter().rposition(|b| *b != 0).ok_or("record without a content type")?;
        if end > MAX_PLAIN {
            return Err("record too long".into());
        }
        Ok((plain[end], &plain[..end]))
    }
}

/// Length of the first record in `buf`, if all of it has arrived.
pub fn complete_record(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < HEADER {
        return Ok(None);
    }
    let len = HEADER + u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len > HEADER + MAX_PLAIN + 256 {
        return Err("record too long".into());
    }
    Ok((buf.len() >= len).then_some(len))
}

/// Both directions of one connection, after the handshake.
pub struct Records {
    pub tx: Direction,
    pub rx: Direction,
    /// Start of a handshake message whose end is in a later record.
    pub handshake: Vec<u8>,
    /// The peer asked for a KeyUpdate and we have not sent it yet.
    pub owe_key_update: bool,
}

pub enum Received {
    Data,
    CloseNotify,
    Nothing,
}

impl Records {
    pub fn new(tx: Direction, rx: Direction) -> Self {
        Self { tx, rx, handshake: Vec::new(), owe_key_update: false }
    }

    pub fn suite_id(&self) -> u16 {
        self.tx.suite.id
    }

    pub fn send(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<()> {
        for chunk in data.chunks(MAX_PLAIN) {
            if self.owe_key_update || self.tx.seq >= self.tx.suite.rekey_after {
                self.send_key_update(false, out)?;
            }
            self.tx.seal(APPDATA, chunk, out);
        }
        Ok(())
    }

    pub fn send_alert(&mut self, level: u8, description: u8, out: &mut Vec<u8>) {
        self.tx.seal(ALERT, &[level, description], out);
    }

    /// Send KeyUpdate under the old key, then switch our sending key.
    pub fn send_key_update(&mut self, ask_peer: bool, out: &mut Vec<u8>) -> Result<()> {
        let next = self.tx.next()?;
        self.tx.seal(HANDSHAKE, &[24, 0, 0, 1, ask_peer as u8], out);
        self.tx = next;
        self.owe_key_update = false;
        Ok(())
    }

    /// Process one complete record. Application data is appended to `out`.
    pub fn receive(&mut self, record: &mut [u8], out: &mut Vec<u8>) -> Result<Received> {
        let (typ, data) = self.rx.open(record)?;
        if typ != HANDSHAKE && !self.handshake.is_empty() {
            return Err("handshake message interrupted by another record type".into());
        }
        match (typ, data) {
            (APPDATA, _) => {
                out.extend_from_slice(data);
                Ok(Received::Data)
            }
            (ALERT, [_, 0]) => Ok(Received::CloseNotify),
            (ALERT, [_, 90]) => Ok(Received::Nothing), // user_canceled, a close_notify follows
            (ALERT, _) => Err(format!("peer sent alert {data:?}")),
            (HANDSHAKE, _) => {
                self.handshake.extend_from_slice(data);
                self.handshake_messages()?;
                Ok(Received::Nothing)
            }
            _ => Err(format!("unexpected content type {typ}")),
        }
    }

    fn handshake_messages(&mut self) -> Result<()> {
        while let [typ, a, b, c, rest @ ..] = &self.handshake[..] {
            let len = u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if len > 1 << 17 {
                return Err("handshake message too long".into());
            }
            if rest.len() < len {
                return Ok(());
            }
            match (*typ, &rest[..len]) {
                (24, [ask @ (0 | 1)]) => {
                    // The key changes here, so nothing may follow in the same record.
                    if rest.len() != len {
                        return Err("data after KeyUpdate in the same record".into());
                    }
                    self.owe_key_update |= *ask == 1;
                    self.rx = self.rx.next()?;
                }
                (4, _) => {} // NewSessionTicket: we never resume, so ignore it
                (t, _) => return Err(format!("unexpected handshake message {t}")),
            }
            self.handshake.drain(..4 + len);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    // RFC 8448 section 3, "Simple 1-RTT Handshake", application traffic.
    const CLIENT_SECRET: &str = "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5";
    const SERVER_SECRET: &str = "a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643";
    const CLIENT_DATA: &str = "17 03 03 00 43 a2 3f 70 54 b6 2c 94 d0 af fa fe 82 28 ba 55 cb ef ac ea 42 f9 14
        aa 66 bc ab 3f 2b 98 19 a8 a5 b4 6b 39 5b d5 4a 9a 20 44 1e 2b 62 97 4e 1f 5a 62 92 a2 97 70 14 bd 1e 3d
        ea e6 3a ee bb 21 69 49 15 e4";

    #[test]
    fn rfc8448_keys() {
        let client = Direction::from_secret(&SUITES[0], hex(CLIENT_SECRET));
        assert_eq!(client.key, hex("17422dda596ed5d9acd890e3c63f5051"));
        assert_eq!(client.iv[..], hex("5b78923dee08579033e523d9"));
        let server = Direction::from_secret(&SUITES[0], hex(SERVER_SECRET));
        assert_eq!(server.key, hex("9f02283b6c9c07efc26bb9f2ac92e356"));
        assert_eq!(server.iv[..], hex("cf782b88dd83549aadf1e984"));
    }

    #[test]
    fn rfc8448_client_record() {
        let payload: Vec<u8> = (0..50).collect();
        let mut sealed = Vec::new();
        Direction::from_secret(&SUITES[0], hex(CLIENT_SECRET)).seal(APPDATA, &payload, &mut sealed);
        assert_eq!(sealed, hex(CLIENT_DATA));
        let mut client = Direction::from_secret(&SUITES[0], hex(CLIENT_SECRET));
        assert_eq!(client.open(&mut sealed).unwrap(), (APPDATA, &payload[..]));
        assert_eq!(client.seq, 1);
    }

    fn pair() -> (Records, Records) {
        let c = || Direction::from_secret(&SUITES[0], hex(CLIENT_SECRET));
        let s = || Direction::from_secret(&SUITES[0], hex(SERVER_SECRET));
        (Records::new(c(), s()), Records::new(s(), c()))
    }

    #[test]
    fn key_update_switches_after_the_message() {
        let (mut a, mut b) = pair();
        let (mut wire, mut plain) = (Vec::new(), Vec::new());
        a.send(b"one", &mut wire).unwrap();
        a.send_key_update(true, &mut wire).unwrap();
        a.send(b"two", &mut wire).unwrap();
        while let Some(n) = complete_record(&wire).unwrap() {
            b.receive(&mut wire[..n], &mut plain).unwrap();
            wire.drain(..n);
        }
        assert_eq!(plain, b"onetwo");
        assert!(b.owe_key_update);
        assert_eq!(b.rx.seq, 1); // counter restarted
        b.send(b"reply", &mut wire).unwrap(); // must carry the owed KeyUpdate first
        assert_eq!(b.tx.seq, 1);
        let n = complete_record(&wire).unwrap().unwrap();
        assert!(matches!(a.receive(&mut wire[..n], &mut plain), Ok(Received::Nothing)));
        a.receive(&mut wire[n..], &mut plain).unwrap();
        assert_eq!(plain, b"onetworeply");
    }

    #[test]
    fn rekeys_before_the_aes_gcm_limit() {
        let (mut a, _) = pair();
        a.tx.seq = SUITES[0].rekey_after;
        let old = a.tx.key.clone();
        a.send(b"x", &mut Vec::new()).unwrap();
        assert!(a.tx.key != old && a.tx.seq == 1);
    }

    #[test]
    fn padding_split_handshake_and_tampering() {
        let (mut a, mut b) = pair();
        let mut out = Vec::new();
        // "hi" + type 23 + zero padding, sealed by hand as one inner plaintext.
        let mut wire = Vec::new();
        a.tx.seal(0, b"hi\x17\0\0\0", &mut wire);
        assert!(matches!(b.receive(&mut wire, &mut out), Ok(Received::Data)));
        assert_eq!(out, b"hi");
        // A session ticket split over two records.
        for part in [&[4u8, 0, 0, 3, 1][..], &[2, 3]] {
            wire.clear();
            a.tx.seal(HANDSHAKE, part, &mut wire);
            assert!(matches!(b.receive(&mut wire, &mut out), Ok(Received::Nothing)));
        }
        assert!(b.handshake.is_empty());
        wire.clear();
        a.send(b"x", &mut wire).unwrap();
        *wire.last_mut().unwrap() ^= 1;
        assert!(b.receive(&mut wire, &mut out).is_err());
    }
}
