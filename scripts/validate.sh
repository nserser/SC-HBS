#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --offline --locked --release --workspace
cargo test --offline --locked --release --workspace
python3 tests/differential.py
cargo run --offline --locked --release -p schbs-core --example kernels
