#!/bin/sh
# Everything: record code against RFC 8448, rustls facts, then the experiment. About 30 s.
set -e
cd "$(dirname "$0")"
cargo test --release --quiet
cargo run --release --quiet -- test "$@"
