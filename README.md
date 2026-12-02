# SC-HBS — research implementation and experimental artifact

**Implementation release: v0.8. Manuscript: v0.70, _Preprocessing and Interaction in Stateful Threshold Hash-Based Signatures_.**

This repository provides the single current Rust implementation of SC-HBS (coded, one round) and SC-HBS-R2 (randomized, two rounds), local research reproductions of the ASPEN explicit-share, Haystack, PRAWNS-Hash and indexed PRAWNS representations, and the scripts and data supporting the paper. All commands below are run from this directory. The manuscript is unchanged.

## 1. Install and build

Target environment: Linux x86-64, a trusted Rust/Cargo toolchain supporting edition 2024, OpenSSL 3.x (`libcrypto`), SQLite 3, Python 3 and GNU time. The workspace uses no external Cargo crates. On Ubuntu/Debian:

```sh
sudo apt update
sudo apt install build-essential pkg-config libssl-dev libsqlite3-dev python3 time
```

Install a trusted Rust toolchain using the official instructions at https://rustup.rs/ (or your institution's verified compiler distribution), and make `cargo` and `rustc` available on PATH. The original measurements used the supplied toolchain recorded in `experimental-evidence/environment-new.txt`; its official authenticity was not independently verified. This artifact does not distribute that compiler or any prebuilt binaries. The original logs are retained for provenance, not as instructions to install that archive.

```sh
rustc --version
cargo --version
cargo build --offline --locked --release --workspace
```

For the analytical storage figure only, install Matplotlib (e.g. `sudo apt install python3-matplotlib` on Ubuntu/Debian, or install it in a Python virtual environment). All table and numerical-text regeneration uses the Python standard library. The release executables are `target/release/schbs-coded`, `target/release/schbs-r2`, `target/release/baseline-disk`, and the other workspace tools. See `specification/` for the CLI and wire formats.

## 2. Run the implementation

### Quick end-to-end demonstration (both schemes)

```sh
python3 reproduce/run_paper.py smoke --out runs/smoke
```

This builds v0.8 and runs the local 4-trustee, 3-of-4, height-5 workload for coded and R2, with one signing trial and independent public transcript/native LMS checks. It is a functionality smoke test, not a paper performance result. Always choose a **new output directory** for each invocation.

### Run the individual roles

For individual local protocol workflows, use new disposable provisioning, copy the trusted manifest pin printed by the dealer and pass it to the evaluation harness:

```sh
umask 077
mkdir -p runs
BIN=target/release/schbs-coded
$BIN dealer runs/coded-setup 4 3 1 5 4 2
# Replace the placeholder with the 64 hexadecimal digits printed by the dealer.
PIN='REPLACE_WITH_TRUSTED_MANIFEST_PIN'
python3 scripts/coded_evaluate.py "$BIN" runs/coded-setup "$PIN" runs/coded-demo \
  --leaf 0 --workers 2 --last-quorum --python
```

```sh
umask 077
mkdir -p runs
BIN=target/release/schbs-r2
$BIN dealer runs/r2-setup 4 3 3 1 5 4 4 2
PIN='REPLACE_WITH_TRUSTED_MANIFEST_PIN'
python3 scripts/r2_evaluate.py "$BIN" runs/r2-setup "$PIN" runs/r2-demo \
  --leaf 0 --workers 2 --python
```

The coded harness executes signing and public combination; the R2 harness executes receipt issuance, preparation, opening and public combination. See `specification/coded.md` and `specification/r2.md` for the precise per-role commands. Manual dealer setups retain private test state; keep it private and delete disposable setups when finished. Do not copy, reset, clone or restore a trustee's state. The benchmark launchers provision fresh keys and remove their temporary setup directories during normal cleanup.

## 3. Regenerate the paper's results without running new experiments

```sh
python3 reproduce/regenerate.py --out reproduced/archived
# Include the storage-regime figure (requires matplotlib):
python3 reproduce/regenerate.py --out reproduced/archived-with-figure --figure
# Independently verify the 242 archived public signatures and altered-message rejection:
python3 experimental-evidence/verify_new.py .
```

This recreates all 11 experimental LaTeX table bodies, including 5 used by v0.70 and 6 retained for extended/historical evidence, and all 3 analytical text outputs. It compares each regenerated text file byte-for-byte with the archived reference and writes a SHA-256 manifest. The optional figure is recreated from the same formulas; PDF metadata/fonts/library versions can change the binary file. No Rust build is necessary for these commands. The Python verifier is separate from the Rust implementation, not a third-party LMS product.

**Important provenance distinction:** the full-capacity H10 reference and its variability were measured with v0.7; the H5 fixed-quorum demand and resident network campaigns were measured with v0.8. The original measurements retain those identities. This repository contains **only v0.8 executable implementation source**, not a second v0.7 workspace. Repeating the reference workload using the current implementation produces new v0.8 measurements, not the historical v0.7 timing data. Reproducibility of the published numbers means regenerating them from the preserved original raw measurements; new timing measurements will vary.

## 4. Rerun experiments with v0.8

The main runner uses one workspace for every campaign, forces the common prefix SHA-256 backend, records commands and backend selections, requires a fresh destination, and checks configuration failures and trial counts. Inspect the complete planned commands first:

```sh
python3 reproduce/run_paper.py all --out runs/full --dry-run
```

For a CPU-independent coded arithmetic selection (reference, direct directions; default):

```sh
python3 reproduce/run_paper.py reference --out runs/reference
python3 reproduce/run_paper.py capacity --out runs/capacity
python3 reproduce/run_paper.py network --out runs/network
```

The exact optional coded dealer mode used by the paper's newer campaigns is `gfni` plus `factor`. It needs AVX2 and GFNI support; it affects coded dealer arithmetic only. On a compatible CPU, the full workload can be repeated in one new directory:

```sh
python3 reproduce/run_paper.py all --out runs/full --arithmetic gfni --direction factor
python3 reproduce/regenerate.py --runs runs/full --out reproduced/fresh --figure
```

On other supported Linux x86-64 CPUs use `--arithmetic portable --direction factor` or omit both flags for the reference/direct mode. The alternative backend changes timing, not the intended wire-format outputs. `all` is the three paper campaigns (reference, capacity, network), not every historical ablation. Fresh aggregation requires a completed `all` run manifest, and regenerates current table bodies from new measurements; older sweep, old-network and arithmetic tables remain explicitly archived. It never replaces the paper's original data. If a stage fails, inspect the manifest and failure files and rerun into a new directory. Do not resume from signing state.

| Stage | Workload | Main script(s) |
| --- | --- | --- |
| `smoke` | N=4, H5, both schemes, one trial | `scripts/matched_evaluate.py`, `tests/role_public.py` |
| `reference` | N=8 H5 and N=40 H10, 5 trials per role mode, reference last leaf | `scripts/role_ablation.py`, `scripts/role_fixed_context.py` |
| `capacity` | N=8,t=6,f=2, fixed first six trustees, 32 requests; H5 all schemes and H10 Haystack | `scripts/matched_evaluate.py` |
| `network` | N=40,t=r=30,f=10,H5, 4 link conditions × 3 observations/profile, resident roles | `scripts/paper_network.py` |

The N40 H10 reference campaign materializes all 1024 leaves. It can use substantial disk space and runtime, including the explicit-share baseline's gigabyte-scale private files; allow several GiB of free space, plus room for build outputs and public transcripts. The paper's host was a virtualized AMD EPYC 9V74 with a four-CPU-equivalent quota and 4 GiB RAM. Keep the environment and worker allocation comparable if interpreting timings. Haystack's dealer uses a single worker. Run measurements on an idle host; do not treat different machines or backend modes as directly matched comparisons.

The network harness uses loopback TCP with independent per-link application-level delay/rate shaping and round barriers; it does not require network privileges and is not an actual WAN. The H5 Haystack fixed-quorum run completing only two requests is an expected capacity outcome, not a failed configuration. No baseline is security-equivalent to the proposed profiles.

## 5. Result-to-script mapping

| Paper v0.70 result | Regeneration / raw input | Output |
| --- | --- | --- |
| Section 7 full reference measurements (`tab:exp-reference`) | `experimental-evidence/generate_tables.py`; `inherited/validation/role_initialization/reference/` (v0.7) | `tables/reference.tex` |
| Appendix K observed reference ranges (`tab:exp-ranges`) | Same source | `tables/range.tex` |
| Appendix K fixed-quorum demand (`tab:exp-capacity`) | `new/fixed8-new-h5/`, `new/fixed8-new-h10/` (v0.8) | `tables/capacity.tex` |
| Section 7 resident transport (`tab:exp-network`) | `new/network-h5/` (v0.8) | `tables/network.tex` |
| Appendix K transport ranges (`tab:exp-net-range`) | Same source | `tables/network-range.tex` |
| Appendix J resource and BCH counts | `analysis/resource_counts.py` | `analysis/resource_counts.txt` |
| Appendix J comparative work and indexed reads | `analysis/comparative_counts.py` | `analysis/comparative_counts.txt` |
| Section 7 storage-regime figure and Appendix J sensitivity | `analysis/positioning_counts.py --figures` | `analysis/positioning_counts.txt`, `figures/storage-regimes.pdf` |
| Extended experiments (not active v0.70 tables) | `experimental-evidence/generate_tables.py` on retained raw metrics | `roles`, `physical`, `small`, `sweep`, `old-network`, `arithmetic` table bodies |

The raw input paths in the table are relative to `experimental-evidence/`. All table paths in `reproduced/` are relative to the chosen regeneration destination. The source generator retains the paper's original directory layout; the wrapper constructs an isolated temporary view to avoid overwriting the published results. See `docs/EXPERIMENTS.md` for direct campaign commands, additional scripts and validation scope.

## 6. Tests and security scope

```sh
cargo test --offline --locked --release --workspace
python3 tests/differential.py
python3 experimental-evidence/verify_new.py .
sh scripts/validate_dealer_arithmetic.sh
```

The complete original validation scripts, historical measurement logs and public fixtures are included. Historical README files are provenance documents for the evolution of **this** workspace, not separately executable versions; use this README for installation and current commands. See `specification/` for the construction/encoding details and `validation/` for extended data. Tests check implementation behavior, not a proof of cryptographic security. The prototype assumes trusted setup, independent local approval, monotone durable state and authenticated repository pins; all roles in the harness run under one OS identity. No physical rollback/cloning resistance, power-loss certification, production transport, side-channel or complete erasure claim is made. Do not use the test provisioning for production.

## 7. Repository layout

```
crates/                  single current Rust workspace (v0.8)
reference/, tests/       Python reference checks and test drivers
specification/           detailed algorithm, encoding and role documentation
scripts/                 original campaign and validation scripts + paper_network.py
reproduce/               new single-version runner and non-destructive regeneration wrapper
analysis/                original paper calculation scripts and exact expected output
experimental-evidence/   paper's raw archived data and table generator
validation/              complete inherited public validation/extended results
experiments/             isolated implementation microbenchmarks
test-vectors/            public research fixtures
tables/, figures/        reference generated outputs
docs/                    provenance, result mapping and verification report
```

No earlier implementation workspace, private provisioning, compiler distribution or build directory is included. Original source archive fingerprint and paper measurement provenance are in `docs/`. No software license was supplied by the source archives; confirm the authors' license and distribution rights before publishing the repository publicly. For anonymous review, follow the venue's artifact-access policy.
