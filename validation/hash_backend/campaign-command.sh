#!/bin/bash
set -e
for mode in legacy fetched prefix; do echo "MODE $mode"; SCHBS_HASH_BACKEND=$mode python3 scripts/matched_evaluate.py /tmp/hash-ablation-n8-$mode --n 8 --height 5 --trials 5 --schemes coded r2 haystack aspen prawns prawns-indexed --check-transcript; done
for mode in legacy fetched prefix; do echo "MODE N40 $mode"; SCHBS_HASH_BACKEND=$mode python3 scripts/matched_evaluate.py /tmp/hash-ablation-n40-$mode --n 40 --height 5 --trials 5 --schemes coded r2 haystack-designated aspen-stream --designated --check-transcript; done
