# Can a proxy hand a live TLS connection to a new process, in userspace only?

Yes, on one machine. In the main test 100 TLS connections each moved through 20 new proxy processes
under constant traffic. No client reconnected, and no byte was lost, repeated or reordered. There is
no kTLS and no kernel module. Stage 2 (TLS on both sides, three cipher suites) also passes.

## Results

Command: `./run-all.sh` (28 s). One test: `cargo run --release -- test "partial record"`.
Last run, 23 December 2026, 02:56 CET: 11 unit tests and 100 checks, 0 failed. The 100 are the 25
checks below in four configurations: AES-128-GCM with a plain backend, then TLS on both sides with
AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. Repeats without a failure: Stage 1 ten times, each
Stage 2 configuration five times.

| Test | Result | Stage 1 evidence |
|---|---|---|
| 1 Baseline without handoff | pass | 10 of 10 connections broke |
| 2 One connection, one handoff | pass | |
| 3 100 connections, 20 replacements | pass | 2000 moves, 210 MB checked |
| 4 Idle connections | pass | includes 5 silent since their handshake |
| 5 Partial record | pass | cut after 1, 4, 5, 6, 1000 and 3021 bytes, moved twice |
| 6 Unsent bytes | pass | 67,581 B to the client, 74,173 B to the backend |
| 7 Key updates from both sides | pass | before, between and after 5 handoffs |
| 8 Half-close before and after | pass | |
| 9 New process killed | pass | 4 fixed points, plus 25 kills at varying moments |
| 10 Version mismatch | pass | connection stays, a later handoff works |
| 11 New connections | pass | 960 opened during 20 replacements, 0 failed |
| 12 openssl s_client (4.1.0) | pass | 3 handoffs, also with key updates |
| Sabotage a, b, c | each fails its test | |

I added two more sabotage switches. If the old proxy keeps running after the handoff, or the hidden
key update below is not flushed, the tests fail too.

Ownership: every record our code encrypts is logged with a hash of its key and its counter. Over all
processes, each key's counters must rise by exactly one, and nobody may encrypt after giving a
connection away. This held in every test, including all kills.

## Pause per connection

Measured from the old proxy deciding to stop a connection until the new process starts running it.
2000 moves per configuration, release build, AMD Ryzen 5 3600, Linux 7.2.11-arch1-1.

| | Median | 99th percentile | Maximum |
|---|---|---|---|
| AES-128, plain backend | 51 us | 288 us | 818 us |
| TLS both sides, AES-128 | 53 us | 301 us | 1212 us |
| TLS both sides, AES-256 | 60 us | 219 us | 811 us |
| TLS both sides, ChaCha20 | 54 us | 262 us | 817 us |

One earlier run had a single pause of 9.7 ms. I did not look for the cause.

Message size: 198 B with a plain backend, 362 to 490 B with TLS on both sides, plus any buffered
bytes (largest seen in Stage 1: 107 KB). Record code: 199 lines without comments and tests
(`src/record.rs`).

## What broke, and why

1. **The design loses a key update.** When the client asks for a key update, rustls 0.23.49 switches
   its own sending key at once but keeps the reply in a private queue until its next write.
   `wants_write()` says false and extraction succeeds, so the reply vanishes and the client cannot
   decrypt anything after it. It needs a silent backend at the wrong moment, so it would be rare and
   hard to find in production. Fix: an empty write before extraction. Without the fix, the test fails.
2. **rustls drops more than partial records.** Your reading was right: they vanish without an error.
   So does decrypted data that was not read yet, and so does half a session ticket. `src/facts.rs`
   proves all of these.
3. **The half ticket is not fixed.** It matters only where the proxy is the TLS client. A backend may
   split a ticket over two records, and then whole records are not enough. rustls does not
   show this state. I expect the new proxy to close such a connection; I did not test that end to end.
4. **"No matching secret, do not move" comes too late.** You only find out after extraction, which has
   already consumed the rustls connection. The old proxy carries on with the record code, but cannot
   follow another key update.
5. **A crash of the new process loses everything moved so far,** not only the connection in transit.
   In the kill test 665 connections closed over 25 kills. The rest stayed in the old proxy and worked.
6. **A client that connects and never finishes its handshake delays the replacement** by 3 s, a limit
   I chose. The other connections keep running.
7. **Two of my tests were wrong at first.** The idle test had a race. The kill test hit the middle of a
   handoff in only 1 of 25 tries; I slowed the handoff down and it now requires at least 12.

Items 1 to 4 share a cause: rustls has been running for a while when its state is taken. Extracting
right after the handshake, before any application data, should remove all four. The price is that the
199 lines then carry all traffic from the start. I did not test this.

## What this does not prove

- **Real networks.** Everything ran on localhost, without loss, delay or small packets.
- **Scale.** 100 connections at a time, moved one after the other. Total handoff time for thousands was
  not measured.
- **Other hosts.** Passing sockets works only within one kernel. Moving or sharing a connection between
  hosts is a different problem.
- **Real proxies.** This one only copies bytes. HTTP/2, or backend connections shared by several
  clients, have state of their own that would have to move too.
- **Other clients.** Only rustls and OpenSSL were tested, no browsers.
- **Upgrades.** Old and new were always the same binary.
- **Security.** Nobody has reviewed the record code. Keys are not wiped from memory, the handoff socket
  does not check who connects, and after a bad record the connection closes without a TLS alert.
- **RFC 8448.** I typed its example values from memory. The code reproduces the keys, IVs and the
  encrypted client record exactly, but I did not compare them with the RFC text.
