#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
cargo build --offline --locked --release --workspace
sh scripts/validate_baselines.sh
# Bundled data contains only released public transcripts and signatures.
python3 tests/matched_public.py validation/matching/runs
python3 tests/validate_matching_fixtures.py validation/matching
