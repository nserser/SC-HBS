#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
sh scripts/validate_hash_backend.sh
export SCHBS_HASH_BACKEND=prefix
python3 tests/role_initialization.py
python3 tests/role_public.py validation/role_initialization/h5 validation/role_initialization/reference
