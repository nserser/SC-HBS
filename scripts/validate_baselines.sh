#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
sh scripts/validate_coded.sh
python3 tests/baseline_public.py
python3 scripts/baseline_capacity.py
