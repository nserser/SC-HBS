#!/bin/bash
set -e
cd /mnt/data/matchwork/schbs-v0.4
for n in 8 12 16 24 40; do
 if [ "$n" = 8 ]; then python3 scripts/matched_evaluate.py /tmp/matchedruns/n8 --n 8 --trials 7 --network;
 elif [ "$n" = 12 ] || [ "$n" = 16 ]; then python3 scripts/matched_evaluate.py /tmp/matchedruns/n$n --n $n --trials 7 --schemes coded r2 haystack-designated aspen prawns prawns-indexed --designated;
 else python3 scripts/matched_evaluate.py /tmp/matchedruns/n$n --n $n --trials 7 --schemes coded r2 haystack-designated aspen --designated;
 fi
done
python3 scripts/matched_evaluate.py /tmp/matchedruns/fixed4h5 --n 4 --height 5 --trials 32 --fixed-quorum --schemes coded r2 haystack aspen prawns
python3 scripts/matched_evaluate.py /tmp/matchedruns/fixed4h10 --n 4 --height 10 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py /tmp/matchedruns/fixed8h5 --n 8 --height 5 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py /tmp/matchedruns/fixed8h10 --n 8 --height 10 --trials 32 --fixed-quorum --schemes haystack
python3 scripts/matched_evaluate.py /tmp/matchedruns/ref-r2 --n 40 --height 10 --trials 7 --schemes r2 --designated
