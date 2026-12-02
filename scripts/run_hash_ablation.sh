#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
OUT=${1:?fresh output directory}
mkdir "$OUT"
cargo build --offline --locked --release --workspace
for mode in legacy fetched prefix; do
    SCHBS_HASH_BACKEND=$mode python3 scripts/matched_evaluate.py "$OUT/n8-$mode" --n 8 --height 5 --trials 5 --schemes coded r2 haystack aspen prawns prawns-indexed --check-transcript
done
for mode in legacy fetched prefix; do
    SCHBS_HASH_BACKEND=$mode python3 scripts/matched_evaluate.py "$OUT/n40-$mode" --n 40 --height 5 --trials 5 --schemes coded r2 haystack-designated aspen-stream --designated --check-transcript
done
python3 scripts/hash_fixture_ablation.py "$OUT/paired.json"
