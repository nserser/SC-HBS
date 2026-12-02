#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo clippy --offline --locked --release -p schbs-core -p schbs-coded -p schbs-r2 --all-targets -- -D warnings
# Inherited baseline lints are reported but not suppressed or modified.
cargo clippy --offline --locked --release --workspace --all-targets
for mode in legacy fetched prefix; do
  echo "=== Workspace tests: $mode ==="
  SCHBS_HASH_BACKEND=$mode cargo test --offline --locked --release --workspace
done
SCHBS_HASH_BACKEND=prefix sh scripts/validate_matching.sh
cargo build --offline --locked --release -p schbs-core --example hash_backend_vectors
python3 tests/hash_backend.py
