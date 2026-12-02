# SC-HBS v0.8 — coded dealer arithmetic (cumulative research release)

Build from the complete v0.7 source; preserves all inherited sources, specifications, fixtures and validation logs except intentional edits to the coded dealer and its linear map module, plus README additions. No protocol or wire format change. Reference behavior remains the default. New explicit modes implement exact GF(2^9) batched linear maps and optional public Boolean-moment factorization of the direction map. GFNI is not used as AES-field multiplication. Only the coded dealer is changed; inherited baseline and R2 implementations remain unchanged.

```sh
export PATH=/path/to/rust/bin:$PATH
cargo build --offline --locked --release --workspace
sh scripts/validate_dealer_arithmetic.sh
# Disposable setup, if supported by the CPU:
SCHBS_HASH_BACKEND=prefix SCHBS_DEALER_ARITHMETIC=gfni SCHBS_DEALER_DIRECTION=factor \
  target/release/schbs-coded dealer /tmp/new-coded-setup 40 30 10 10 4 4
# Matched H5 phase profiles (disposable setups, no last-leaf validation in this pilot):
python3 scripts/dealer_arithmetic_campaign.py --work /tmp/new-pilot-work --output /tmp/new-pilot-logs \
  --height 5 --repetitions 3 --profile --skip-last-leaf
# Full verified H10 ablation (fresh work/output directories, 4 workers):
python3 scripts/dealer_arithmetic_campaign.py --work /tmp/new-full-work --output /tmp/new-full-logs \
  --height 10 --repetitions 1 --modes reference avx2 gfni avx2-factor gfni-factor
```

Available arithmetic selections: reference (default), portable (batched scalar), avx2 (register-resident shuffles), gfni (AVX2 + GFNI). Direction selections: direct (default), factor (batched modes only). All input dimensions and CPU dispatch are public. The new scripts validate and delete disposable private material; never reuse signing state, clone trustees, or restore old provisionings. Profiling is for research, not deployed secrets.

Proofs, exact workload, layout, security boundaries and prior-art review: `specification/dealer-arithmetic.md`. Raw measurements and validation: `validation/dealer_arithmetic/`. This is research software, not production-certified; no general speedup or constant-time certification claim. All historical v0.1–v0.7 notes and artifacts remain in the archive.
