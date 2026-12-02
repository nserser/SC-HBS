#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# These are experimental PUBLIC synthetic benchmark programs, not signer backends.
# Compiler target may emit AVX instructions before main, so check CPU before running.
TMP=$(mktemp -d);trap 'rm -rf "$TMP"' EXIT
if [ "$(uname -m)" = x86_64 ] && grep -qw avx2 /proc/cpuinfo; then
  gcc -O3 -mavx2 -Wall -Wextra experiments/hash_backend/mb8.c -lcrypto -o "$TMP/mb8"
  "$TMP/mb8"
else echo 'SKIP AVX2 unavailable';fi
if [ "$(uname -m)" = x86_64 ] && grep -qw avx512f /proc/cpuinfo; then
  gcc -O3 -mavx512f -Wall -Wextra experiments/hash_backend/mb16.c -lcrypto -o "$TMP/mb16"
  "$TMP/mb16"
else echo 'SKIP AVX512F unavailable';fi
