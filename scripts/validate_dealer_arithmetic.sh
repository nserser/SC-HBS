#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 scripts/direction_factor_audit.py
sh scripts/validate_role_initialization.sh
