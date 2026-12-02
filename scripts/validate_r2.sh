#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --offline --locked --release --workspace
cargo test --offline --locked --release --workspace
python3 tests/differential.py
D=test-vectors/r2-h10
PIN=$(cat "$D/pin.txt")
python3 tests/r2_reference.py "$D/public" "$PIN" "$D/context.bin" "$D/signature.bin" "$D"/opening-*.bin
target/release/schbs-r2 verify "$D/public/native.pk" "$D/message.bin" "$D/signature.bin"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
target/release/schbs-r2 combine "$D/public" "$PIN" "$D/context.bin" "$TMP/sig.bin" "$D"/opening-*.bin
cmp "$TMP/sig.bin" "$D/signature.bin"
echo 'PASS: public full-reference fixture byte-identical Rust cached combine and independent Python reconstruction'
