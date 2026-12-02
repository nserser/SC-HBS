# SC-HBS — Stateful Threshold Hash-Based Signatures

Research implementation and reproducibility artifact accompanying the paper:

**One Round or Two? — Stateful Threshold Hash-Based Signatures from Symmetric Primitives**  
Anis Bkakria, IRT SystemX, France.

This repository contains a single Rust workspace implementing two threshold signing constructions with native LMS verification:

- **SC-HBS:** one-round signing with a public randomizer and authenticated coded contributions.
- **SC-HBS-R2:** two-round signing with authorization receipts and a hidden prescribed randomizer.

The artifact also includes workload-matched research implementations of ASPEN (explicit-share), Haystack, PRAWNS-Hash and indexed PRAWNS, public test vectors, benchmark scripts, archived measurements, and generators for the paper's tables and analytical results.

## 1. Installation

The supported environment is Linux x86-64, a trusted Rust/Cargo toolchain supporting Rust edition 2024, OpenSSL 3.x, SQLite 3, Python 3 and GNU time. The Rust workspace has no external Cargo crate dependencies.

On Debian or Ubuntu:

```bash
sudo apt update
sudo apt install build-essential pkg-config libssl-dev libsqlite3-dev python3 time
```

Install Rust through the [official instructions](https://rustup.rs/) or a verified institutional distribution. Use a trusted compiler; the authenticity of the compiler distribution used for the archived measurements was not independently verified. The artifact does not ship a compiler or prebuilt executables.

```bash
git clone https://github.com/nserser/SC-HBS.git
cd SC-HBS
rustc --version
cargo --version
cargo build --offline --locked --release --workspace
```

All subsequent commands assume the repository root as the working directory. To generate the optional storage figure, also install Matplotlib:

```bash
sudo apt install python3-matplotlib
```

## 2. Quick start

Run an end-to-end demonstration of both constructions with a 3-of-4 committee, an LMS tree of height 5, and one signing trial per construction:

```bash
python3 reproduce/run_paper.py smoke --out runs/smoke
```

The runner builds the workspace, provisions disposable keys, executes signing and public combination, and invokes independent Python checks of the public transcripts and native LMS signatures. This is a functionality check, not a performance benchmark.

Use a new output directory for every run. Do not reuse, clone or reset trustee signing state.

## 3. Reproduce the published tables and figure

The quickest way to reproduce the paper's numerical results is to regenerate them from the archived measurements, without collecting new timings or building Rust binaries:

```bash
python3 reproduce/regenerate.py --out reproduced/archived
```

To include the analytical storage figure:

```bash
python3 reproduce/regenerate.py --out reproduced/archived-with-figure --figure
```

The regeneration script produces 11 experimental LaTeX table bodies (five principal experimental results and six supplementary or extended outputs), three analytical text files and a SHA-256 manifest. It checks the generated table and analytical text against the archived outputs byte-for-byte. The optional PDF figure is regenerated from the original formulas; fonts and PDF metadata can affect its binary representation.

Independently verify the 242 archived public signatures and altered-message rejection using the supplied Python verifier:

```bash
python3 experimental-evidence/verify_new.py .
```

The verifier is independent of the Rust implementation; it is not an external LMS product.

The archived measurements retain their original software, hardware and configuration provenance in the evidence files and documentation. Regeneration reproduces the published numerical values; new experiments measure the current checkout and need not yield identical timings.

## 4. Run the paper experiments

### Complete experimental campaign

The main runner executes the reference, fixed-quorum capacity and resident-network campaigns using the same Rust workspace. It records commands, toolchain details and backend selections, checks trial counts and failure reports, and preserves the archived data.

Preview the commands without running the experiments:

```bash
python3 reproduce/run_paper.py all --out runs/full --dry-run
```

Run the complete campaign using the default reference arithmetic and direct direction evaluation:

```bash
python3 reproduce/run_paper.py all --out runs/full
python3 reproduce/regenerate.py --runs runs/full --out reproduced/fresh --figure
```

Omit `--figure` if Matplotlib is unavailable. The fresh-data generator requires a completed `all` campaign with a valid `run-manifest.json`; separate campaigns are useful for inspecting individual results but cannot be directly substituted for that manifest.

### Individual campaigns

| Campaign | Command | Workload |
| --- | --- | --- |
| Reference timings | `python3 reproduce/run_paper.py reference --out runs/reference` | 8 trustees, height 5; 40 trustees, height 10; five trials per role mode; last-leaf reference at height 10. |
| Fixed-quorum capacity | `python3 reproduce/run_paper.py capacity --out runs/capacity` | 8 trustees, threshold 6, 32 signing requests; height 5 for all compared profiles and height 10 for Haystack. |
| Resident-network timings | `python3 reproduce/run_paper.py network --out runs/network` | 40 trustees, threshold 30, height 5; four link conditions and three observations per profile. |

### Arithmetic and hashing configuration

The paper runner selects the shared prefix SHA-256 backend. Coded dealer arithmetic can be accelerated on compatible hardware. For an AVX2/GFNI-capable CPU, the accelerated configuration used for the archived capacity and network campaigns is:

```bash
python3 reproduce/run_paper.py all --out runs/full-gfni \
  --arithmetic gfni --direction factor
python3 reproduce/regenerate.py --runs runs/full-gfni \
  --out reproduced/fresh-gfni --figure
```

On a supported CPU without GFNI, portable batched arithmetic with factored directions is available:

```bash
python3 reproduce/run_paper.py all --out runs/full-portable \
  --arithmetic portable --direction factor
```

The default reference/direct mode requires neither AVX2 nor GFNI. These choices affect coded dealer execution costs, not the intended wire-format outputs. Do not compare timings from different hardware or backend configurations as though they were matched measurements.

### Interpreting results

The archived experiments used a virtualized AMD EPYC 9V74 host with a four-CPU-equivalent quota and 4 GiB RAM. Run on an idle host and record hardware, software and worker settings when making comparisons. The full height-10 reference provisions 1,024 leaves and may require several GiB of free disk space, particularly for the explicit-share baseline. Haystack dealer execution uses one worker.

The network experiment uses loopback TCP with per-link application-level delay and rate shaping and round barriers; it is not a physical WAN measurement. In the fixed-quorum height-5 experiment, Haystack's completion of two requests is an expected capacity outcome. The compared baselines are local research reproductions, not the original authors' binaries or security-equivalent instantiations.

Fresh regeneration replaces the active experimental table inputs with the new observations in an isolated output directory. Extended sweep, earlier network and arithmetic-ablation tables continue to use archived evidence. Neither the runner nor the regeneration wrapper overwrites the original paper measurements. If a campaign fails, inspect its manifest and failure reports and use a new directory for the next run.

## 5. Paper results and scripts

The following mapping uses result descriptions and LaTeX labels rather than manuscript-specific table numbers.

| Paper result | Experiment or calculation script | Generated output |
| --- | --- | --- |
| Reference role timings (`tab:exp-reference`) | `scripts/role_ablation.py`, `scripts/role_fixed_context.py` | `tables/reference.tex` |
| Observed reference ranges (`tab:exp-ranges`) | Same reference campaign | `tables/range.tex` |
| Fixed-quorum demand (`tab:exp-capacity`) | `scripts/matched_evaluate.py` | `tables/capacity.tex` |
| Resident transport (`tab:exp-network`) | `scripts/paper_network.py` | `tables/network.tex` |
| Transport variability (`tab:exp-net-range`) | Same network campaign | `tables/network-range.tex` |
| Resource and BCH counts | `analysis/resource_counts.py` | `analysis/resource_counts.txt` |
| Comparative work and indexed reads | `analysis/comparative_counts.py` | `analysis/comparative_counts.txt` |
| Storage regimes and sensitivity | `analysis/positioning_counts.py --figures` | `analysis/positioning_counts.txt`, `figures/storage-regimes.pdf` |

`reproduce/run_paper.py` orchestrates the experimental scripts. `reproduce/regenerate.py` invokes `experimental-evidence/generate_tables.py` and the analytical generators. Output paths in the table are relative to the selected regeneration directory.

Archived inputs for reference timings are under `experimental-evidence/inherited/validation/role_initialization/reference/`; capacity inputs are under `experimental-evidence/new/fixed8-new-h5/` and `experimental-evidence/new/fixed8-new-h10/`; network inputs are under `experimental-evidence/new/network-h5/`. These are evidence directories, not separate implementations. Additional campaign commands and provenance are documented in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md).

## 6. Run the individual protocol roles

The following examples use disposable test setups and the trusted manifest pin printed by the dealer. Replace the placeholder with the actual 64 hexadecimal digits from the corresponding dealer invocation.

**SC-HBS (one round)**

```bash
umask 077
mkdir -p runs
BIN=target/release/schbs-coded
$BIN dealer runs/coded-setup 4 3 1 5 4 2
PIN='REPLACE_WITH_TRUSTED_MANIFEST_PIN'
python3 scripts/coded_evaluate.py "$BIN" runs/coded-setup "$PIN" runs/coded-demo \
  --leaf 0 --workers 2 --last-quorum --python
```

**SC-HBS-R2 (two rounds)**

```bash
umask 077
mkdir -p runs
BIN=target/release/schbs-r2
$BIN dealer runs/r2-setup 4 3 3 1 5 4 4 2
PIN='REPLACE_WITH_TRUSTED_MANIFEST_PIN'
python3 scripts/r2_evaluate.py "$BIN" runs/r2-setup "$PIN" runs/r2-demo \
  --leaf 0 --workers 2 --python
```

The first harness executes signing and public combination; the second executes receipt issuance, preparation, opening and public combination. See [specification/coded.md](specification/coded.md) and [specification/r2.md](specification/r2.md) for role interfaces and encodings. Manual setups contain private test state; keep it private and delete disposable setups when finished.

## 7. Validation

```bash
cargo test --offline --locked --release --workspace
python3 tests/differential.py
python3 experimental-evidence/verify_new.py .
sh scripts/validate_dealer_arithmetic.sh
```

For arithmetic-specific validation, use hardware compatible with the selected backend. Further tests and extended experiments are described in [docs/EXPERIMENTS.md](docs/EXPERIMENTS.md), `specification/` and `validation/`.

The implementation is a research prototype. It assumes trusted setup, independent local approval, monotone durable trustee state and authenticated repository pins. Harness roles execute under a single OS identity. Physical rollback or cloning resistance, power-loss certification, production transport, side-channel resistance and complete erasure are not established. Tests validate implementation behavior; they do not replace the security proofs in the paper. Do not use the test provisioning in production.

## 8. Repository layout

```text
crates/                 Rust implementations and common components
reproduce/              Main experiment launcher and result regeneration
scripts/                Protocol, benchmark and validation drivers
experimental-evidence/  Archived measurements and experimental table generator
analysis/               Analytical resource and comparison calculations
reference/              Independent Python reference implementation
specification/          Algorithms, encodings and role interfaces
tests/                  Differential and public-transcript checks
validation/             Extended validation evidence
experiments/            Implementation microbenchmarks
test-vectors/           Public test fixtures
tables/                 Archived LaTeX table bodies
figures/                Archived analytical figures
docs/                   Experiment instructions and provenance
```

## 9. Citation and license

If you use this artifact, please cite the accompanying paper:

Anis Bkakria. *One Round or Two? — Stateful Threshold Hash-Based Signatures from Symmetric Primitives.* IRT SystemX, France.

Repository: <https://github.com/nserser/SC-HBS>.

This repository is a research artifact. No software license was supplied with the original source archives; contact the author regarding licensing and redistribution permissions.
