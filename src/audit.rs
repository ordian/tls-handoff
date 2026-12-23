//! Test instrumentation, shared by all processes of one test through append-only files.
//! The nonce audit records every (key, counter) used to encrypt, so the test can prove
//! that no two processes ever used the same one. Events are `key=value` lines.

use crate::record::Direction;
use std::{collections::HashMap, fs::File, io::Write, path::Path, sync::OnceLock};

static NONCES: OnceLock<File> = OnceLock::new();
static EVENTS: OnceLock<File> = OnceLock::new();

const SEAL: u32 = 0; // this process encrypts with (key, counter)
const RELEASE: u32 = 1; // this process gave the connection away
const TAKEOVER: u32 = 2; // rustls used every counter below this one

pub fn open(dir: &Path) {
    let append = |name| File::options().append(true).create(true).open(dir.join(name)).expect("open log");
    let _ = NONCES.set(append("nonces"));
    let _ = EVENTS.set(append("events"));
}

/// Monotonic clock, comparable between processes on one machine.
pub fn now_ns() -> u64 {
    let t = nix::time::clock_gettime(nix::time::ClockId::CLOCK_MONOTONIC).unwrap();
    t.tv_sec() as u64 * 1_000_000_000 + t.tv_nsec() as u64
}

/// One write per line, so lines from different processes do not mix.
pub fn event(line: String) {
    if let Some(mut f) = EVENTS.get() {
        let _ = f.write_all(format!("{line} pid={}\n", std::process::id()).as_bytes());
    }
}

fn log(kind: u32, d: &Direction) {
    let Some(mut f) = NONCES.get() else { return };
    // A hash, so the log holds no key material.
    let id = ring::digest::digest(&ring::digest::SHA256, &[&d.key[..], &d.iv].concat());
    let mut rec = [0; 24];
    rec[..8].copy_from_slice(&id.as_ref()[..8]);
    rec[8..16].copy_from_slice(&d.seq.to_le_bytes());
    rec[16..20].copy_from_slice(&std::process::id().to_le_bytes());
    rec[20..].copy_from_slice(&kind.to_le_bytes());
    f.write_all(&rec).expect("audit log");
}

pub fn seal(d: &Direction) {
    log(SEAL, d)
}
pub fn release(d: &Direction) {
    log(RELEASE, d)
}
pub fn takeover(d: &Direction) {
    log(TAKEOVER, d)
}

/// For each key: counters must rise by exactly one over all processes, and a process
/// must not encrypt after it released the key. Returns the numbers of records and of keys.
pub fn check(dir: &Path) -> Result<(usize, usize), String> {
    struct Key {
        next: u64,
        released_by: Vec<u32>,
    }
    let data = std::fs::read(dir.join("nonces")).map_err(|e| e.to_string())?;
    let mut keys: HashMap<[u8; 8], Key> = HashMap::new();
    let mut seals = 0;
    for rec in data.chunks_exact(24) {
        let id = rec[..8].try_into().unwrap();
        let seq = u64::from_le_bytes(rec[8..16].try_into().unwrap());
        let pid = u32::from_le_bytes(rec[16..20].try_into().unwrap());
        let key = keys.entry(id).or_insert(Key { next: 0, released_by: vec![] });
        match u32::from_le_bytes(rec[20..].try_into().unwrap()) {
            SEAL => {
                if seq != key.next {
                    return Err(format!("nonce audit: pid {pid} used counter {seq}, expected {}", key.next));
                }
                if key.released_by.contains(&pid) {
                    return Err(format!("nonce audit: pid {pid} encrypted after giving the connection away"));
                }
                key.next += 1;
                seals += 1;
            }
            RELEASE => key.released_by.push(pid),
            _ => key.next = seq,
        }
    }
    Ok((seals, keys.len()))
}

#[test]
fn check_finds_reuse() {
    let dir = std::env::temp_dir().join(format!("tls-handoff-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let run = |records: &[(u64, u32, u32)]| {
        let bytes: Vec<u8> = records
            .iter()
            .flat_map(|(seq, pid, kind)| [&[7; 8], &seq.to_le_bytes()[..], &pid.to_le_bytes(), &kind.to_le_bytes()].concat())
            .collect();
        std::fs::write(dir.join("nonces"), bytes).unwrap();
        check(&dir)
    };
    let good = [(5, 1, TAKEOVER), (5, 1, SEAL), (6, 1, RELEASE), (6, 2, SEAL)];
    assert_eq!(run(&good), Ok((2, 1)));
    assert!(run(&[(0, 1, SEAL), (0, 2, SEAL)]).is_err()); // same counter twice
    assert!(run(&[(0, 1, SEAL), (1, 1, RELEASE), (1, 1, SEAL)]).is_err()); // after release
    std::fs::remove_dir_all(&dir).unwrap();
}
