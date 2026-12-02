#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export SCHBS_HASH_BACKEND=prefix
cargo build --offline --locked --release --workspace
out="${1:?new output directory}"
mkdir -p "$out"
python3 scripts/role_ablation.py "$out/h5" --n 8 --height 5 --trials 5 --compact
python3 scripts/role_ablation.py "$out/reference" --n 40 --height 10 --trials 5 --last-leaf --compact --schemes aspen-stream haystack-designated r2 coded
python3 scripts/role_fixed_context.py "$out/reference" "$out/fixed-context.json"
python3 tests/role_public.py "$out/h5" "$out/reference"
