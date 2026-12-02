#!/bin/sh
# Reproduce the measured workloads. Use a fresh disposable output directory.
# Full reference is expensive; no precomputed private material is distributed.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:?provide an absolute, new output directory}
case "$OUT" in /*) ;; *) echo 'absolute path required' >&2; exit 1;; esac
mkdir "$OUT"
cargo build --offline --locked --release --workspace
for n in 4 8; do
  trials=7
  [ "$n" -ne 4 ] || trials=5
  python3 scripts/matched_evaluate.py "$OUT/n$n" --n "$n" --trials "$trials" --network
done
for n in 12 16; do
  python3 scripts/matched_evaluate.py "$OUT/n$n" --n "$n" --trials 7 --designated --schemes coded r2 haystack-designated aspen prawns prawns-indexed
done
for n in 24 40; do
  python3 scripts/matched_evaluate.py "$OUT/n$n" --n "$n" --trials 7 --designated --schemes coded r2 haystack-designated aspen
done
python3 scripts/matched_evaluate.py "$OUT/fixed4h5" --n 4 --trials 32 --fixed-quorum --schemes coded r2 haystack aspen prawns
python3 scripts/matched_evaluate.py "$OUT/fixed4h10" --n 4 --height 10 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py "$OUT/fixed8h5" --n 8 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py "$OUT/fixed8h10" --n 8 --height 10 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py "$OUT/ref-r2" --n 40 --height 10 --trials 7 --designated --schemes r2
# Intentionally no fixed time cap here: hardware varies. Use an external timeout if needed.
# On interruption, terminate all child processes and securely dispose of the incomplete test setup.
python3 scripts/matched_evaluate.py "$OUT/ref-all" --n 40 --height 10 --trials 7 --network --last-leaf --check-transcript --designated --schemes coded r2 aspen-stream haystack-designated
python3 tests/matched_public.py "$OUT"
python3 scripts/matched_summary.py "$OUT" "$OUT/summary"
