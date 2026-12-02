# Experiment commands and provenance

All runnable code in this artifact comes from SC-HBS v0.8. Historical timings in the data retain the version and configuration under which they were measured. The H10 reference numbers use v0.7 with prefix hashing, while fixed-quorum and resident-link measurements use v0.8 with prefix hashing and optional GFNI/factored coded setup. No historical implementation snapshot is included. The benchmark wrappers do not rewrite these original inputs.

## Direct commands underlying the main launcher

After the build in the root README, the following commands reproduce the workloads with the current source, not the exact old timing values. Prefer `reproduce/run_paper.py`, which checks trial counts and failure manifests and records provenance. Select unique output paths and a compatible backend. In particular use the reference defaults or substitute portable batching if AVX2/GFNI is unavailable.

```sh
umask 077
export SCHBS_HASH_BACKEND=prefix
export SCHBS_DEALER_ARITHMETIC=reference
export SCHBS_DEALER_DIRECTION=direct
mkdir -p runs/direct
# Reference workloads, now using v0.8:
python3 scripts/role_ablation.py runs/direct/h5 --n 8 --height 5 --trials 5 --compact
python3 scripts/role_ablation.py runs/direct/reference --n 40 --height 10 --trials 5 --last-leaf --compact --schemes aspen-stream haystack-designated r2 coded
python3 scripts/role_fixed_context.py runs/direct/reference runs/direct/fixed-context.json
python3 tests/role_public.py runs/direct/h5 runs/direct/reference
# Fixed demand:
python3 scripts/matched_evaluate.py runs/direct/fixed8-new-h5 --n 8 --height 5 --schemes aspen coded r2 prawns prawns-indexed haystack --fixed-quorum --trials 32 --check-transcript
python3 scripts/matched_evaluate.py runs/direct/fixed8-new-h10 --n 8 --height 10 --schemes haystack --fixed-quorum --trials 32 --check-transcript
python3 tests/role_public.py runs/direct/fixed8-new-h5 runs/direct/fixed8-new-h10
# Resident links:
mkdir runs/direct/network-h5
for scheme in aspen-stream coded haystack-designated r2; do
  python3 scripts/paper_network.py runs/direct/network-h5/$scheme --scheme "$scheme"
done
python3 tests/role_public.py runs/direct/network-h5
```

The direct commands are useful to study individual campaigns. To aggregate a fully fresh set via `reproduce/regenerate.py --runs`, use the `all` launcher (the direct commands do not produce its run manifest). An interrupted run is not an accepted dataset. `matched_evaluate.py` records configuration failures in `failures.json`; inspect the file even when its exit code is zero. Keep failed observations visible. The paper's `generate_tables.py` expects the historical layout, so do not edit the data or copy new outputs over it; use the isolated wrapper.

## Extended campaigns

These scripts are retained from v0.8 for extended or historical evidence; their old results are not all part of the v0.70 manuscript. The same workloads may be rerun using the single current workspace. Consult each script's help and corresponding original specification before execution. Use disposable state.

| Campaign | Scripts | Documentation/data |
| --- | --- | --- |
| Individual implementations | `coded_evaluate.py`, `r2_evaluate.py` | `specification/coded.md`, `specification/r2.md` |
| Baseline pilots and capacity | `baseline_pilot.py`, `baseline_capacity.py` | `README.baselines-v0.4.md`, `validation/` |
| Matched committee and network sweeps | `run_matching_campaign.sh`, `matched_evaluate.py`, `collect_matching.py`, `matched_summary.py`, `matching_report.py`, `package_matching.py` | `validation/matching/` |
| Hash exact-output ablations | `run_hash_ablation.sh`, `hash_fixture_ablation.py`, `collect_hash_ablation.py`, `run_hash_multibuffer.sh` | `specification/hash-backend.md`, `validation/hash_backend/`, `experiments/hash_backend/` |
| Resident initialization | `run_role_campaign.sh`, `role_ablation.py`, `role_fixed_context.py` | `specification/role-initialization.md`, `validation/role_initialization/` |
| Coded dealer arithmetic | `dealer_arithmetic_campaign.py`, `direction_factor_audit.py`, `validate_dealer_arithmetic.sh` | `specification/dealer-arithmetic.md`, `validation/dealer_arithmetic/`, `README.dealer-arithmetic-v0.8.md` |

For example, the original v0.8 dealer comparison uses a fresh work/output pair:

```sh
python3 scripts/dealer_arithmetic_campaign.py --work runs/dealer-work --output runs/dealer-results --height 10 --repetitions 1 --modes reference avx2 gfni avx2-factor gfni-factor
```

Use compatible hardware for AVX2/GFNI modes; this is an extended ablation, not a new paper claim. The older README instructions refer to the environments and results of their respective historical campaigns and are retained for context, not as installation recommendations.

## Targeted tests from the paper

```sh
cargo test --offline --locked --release -p schbs-coded --test end_to_end full_protocol_adversarial -- --nocapture
cargo test --offline --locked --release -p schbs-r2 --test end_to_end full_protocol_adversarial -- --nocapture
cargo test --offline --locked --release -p schbs-r2 --test end_to_end reference_committee_h5 -- --nocapture
cargo test --offline --locked --release -p schbs-r2 --test end_to_end mixed_receipts_with_r_greater_than_t -- --nocapture
```

The archived log is `experimental-evidence/targeted-tests.log`. The exact original evidence README is retained as `experimental-evidence/README.original.md`. Source and binary fingerprints in the original evidence describe the old campaign, not new binary hashes. The paper's reference and network comparisons use independent workload-matched research implementations, not original authors' binaries or equal-security instantiations; see the preserved manuscript extracts `07-experiments.tex` and `K-experimental-evaluation.tex` for the scientific measurement boundaries. No new cryptographic security claim is made.
