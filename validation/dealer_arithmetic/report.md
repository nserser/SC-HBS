# SC-HBS v0.8 — coded dealer arithmetic investigation

## Decision
GO for optional exact-output arithmetic kernels; HOLD changing the default; STOP pursuing arithmetic alone as the principal dealer optimization. The default remains the inherited reference. No new cryptographic construction or security theorem is claimed. The Boolean-moment identity is an exact specialization of known transforms; see `specification/dealer-arithmetic.md` for derivations, prior art, layout and security boundary.

## Matched evaluation
AMD EPYC 9V74 virtualized host, four worker CPUs of cgroup capacity, OpenSSL 3.5.5, supplied offline Rust 1.100.1, prefix SHA-256 backend, N=40, t=30, f=10, w=4. Compiler archive hash is recorded; external authenticity was not independently verified. No hardware counters available. All configurations have identical wire/storage formats. Reference is inherited v0.7 arithmetic under the common modified dealer wrapper, not the original untouched v0.7 executable. H5 profiles are diagnostic, include timing overhead and scheduling; hash phases include staging. H10 unprofiled measurements use fresh independent random provisioning per mode.

### Final H5 profiles (median of three per-run means, milliseconds per leaf worker)

| mode | mask map | direction map | data map | combined map phases | setup wall s |
|---|---:|---:|---:|---:|---:|
| reference | 6.71 | 13.35 | 6.07 | 26.12 | 3.85 |
| avx2 | 4.78 | 8.44 | 4.64 | 17.89 | 4.09 |
| gfni | 4.34 | 5.95 | 4.63 | 14.94 | 4.04 |
| avx2-factor | 4.75 | 5.61 | 4.69 | 15.17 | 4.09 |
| gfni-factor | 4.49 | 4.15 | 4.39 | 12.90 | 3.98 |

Combined medians need not equal sums of individual phase medians. Reference map phases approximately 6% of measured leaf worker time; mask/data hash and staging approximately 90%. H5 wall times do not establish improvement. Idealized Amdahl bound for a 6% fraction is 1.064x if all else fixed; this is a model, not an absolute machine bound.

### H10 full setup

| campaign | mode | elapsed s | peak RSS KiB |
|---|---|---:|---:|
| direct-stage | reference | 120.41 | 20524 |
| direct-stage | avx2 | 113.79 | 19632 |
| direct-stage | gfni | 113.40 | 19944 |
| final same-binary | reference | 121.42 | 20788 |
| final same-binary | gfni | 114.98 | 21376 |
| final same-binary | gfni-factor | 114.63 | 17252 |

Final run order GFNI, GFNI-factor, reference (randomized). One run per mode per campaign; no confidence intervals, no significance claim. Direct-stage order not randomized. AVX2-factor not run at H10. All six full setups completed and passed last-leaf independent reconstruction and native verification (leaf 1023, 30 opens, 67 cut values, direct/fused/sequential agreement, retry/conflict checks), with 788952376 public bytes and 332000 aggregate private bytes, 2508-byte standard LMS signatures. These full setups used independent random inputs; byte equivalence is instead tested on identical secret inputs at leaf level. Historical v0.7 cross-scheme numbers are contextual, not a contemporaneous matched baseline ablation. R2/baseline code unchanged.

### Algebraic and arithmetic validation

Field GF(2^9), modulus X^9+X^4+1. Three batched backends exhaustively checked all 512^2 field pairs with independent reduction. For direction points 0..489 and exponents 0..28, zero pad to 512, superset XOR transform (2304 XORs), then sparse public moment map (2551 nonzero coefficients; constant coordinate copied, 2550 coefficient products). Exact 490 basis vectors validated per batched backend. Independent Python coefficient audit verifies all 29x512 points. 24 same-input leaf comparisons across four widths, including reference-committee last leaf, compare serialized roots/data and trustee key/correction outputs. Workspace prefix run: 50 tests passed; fmt and strict core/coded/R2 Clippy passed. An extra legacy/fetched full-suite attempt was interrupted by the execution timeout; its partial log does not establish full validation in those modes. Complete inherited composite validation script is supplied but not fully rerun during this milestone. Historical logs retained. No full machine-code constant-time or erasure audit, no non-x86 runtime validation. Intended secret-independent indexing and fixed schedules are documented. GFNI/AVX2 instruction presence checked, not complete disassembly control-flow analysis.

## Design decisions and limitations

Reference default retained, optimized modes opt-in. Existing reference plans kept in all optimized plans; coefficient storage counts exclude these common plans and scratch. Additional batched staging/duplication retained conservatively. No cache miss or energy measurement. No cross-host generalization. No change to proof or protocol security. No new production side-channel certification. Full H10 speedup modest; marginal factorization benefit cannot be distinguished from variability. The earlier v0.6 multi-buffer hash experiments also warn against assuming a straightforward vectorized SHA-256 path will improve overall execution. Future work should only pursue a separately audited exact-output fixed-length hash pipeline with concrete feasibility, not another speculative arithmetic axis.

## Reproduction

See `README.dealer-arithmetic-v0.8.md`. `final-h10/measurements.csv` and per-mode setup/last-leaf logs, `final-h5-profile/` raw timing files, `full/` direct-stage logs, `direction-factor-audit.json`, `final-build-test.log`, and environment/hash records are included. Private temporary setups were deleted after measurement. No new private provisioning material is distributed.
