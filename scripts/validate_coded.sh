#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --offline --locked --release --workspace
cargo test --offline --locked --release --workspace
python3 tests/differential.py
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
for name in coded-h5-N40 coded-h10-N4; do
  D="test-vectors/$name"; PIN=$(cat "$D/pin.txt"); Q=$(cat "$D/leaf.txt")
  python3 tests/coded_reference.py "$D/public" "$PIN" "$Q" "$D/message.bin" "$D/signature.bin" "$D"/opening-*.bin
  target/release/schbs-coded verify "$D/public/native.pk" "$D/message.bin" "$D/signature.bin"
  for mode in combine combine-direct combine-sequential; do
    target/release/schbs-coded "$mode" "$D/public" "$PIN" "$Q" "$D/message.bin" "$TMP/$name-$mode.bin" "$D"/opening-*.bin
    cmp "$TMP/$name-$mode.bin" "$D/signature.bin"
  done
  echo "PASS: $name independent Python and all three Rust combination paths byte identical"
done
D=test-vectors/r2-h10; PIN=$(cat "$D/pin.txt")
python3 tests/r2_reference.py "$D/public" "$PIN" "$D/context.bin" "$D/signature.bin" "$D"/opening-*.bin
target/release/schbs-r2 combine "$D/public" "$PIN" "$D/context.bin" "$TMP/r2.bin" "$D"/opening-*.bin
cmp "$TMP/r2.bin" "$D/signature.bin"
echo 'PASS: inherited R2 public reference fixture'
