# SC-HBS research implementations v0.4.0 — baseline reproductions

Cumulative v0.3 plus independent Haystack, ASPEN explicit-share LMS and PRAWNS-Hash LMS reproductions, ordinary LMS and optional indexed-key PRAWNS. All original schemes retained. No author-provided baseline executable was available. See `specification/baselines.md` for source provenance, decisions and limits.

```sh
cargo build --offline --locked --release --workspace
sh scripts/validate_baselines.sh
python3 scripts/baseline_pilot.py /tmp/fresh-pilot
```

Pilot results are **not publication-grade matched systems benchmarks**: the baseline cores use in-memory arrays and one-process execution, our schemes retain authenticated disk repositories and SQLite. No network, new baseline restart support or security-equivalence guarantee. Raw data and validation in `validation/baselines/`. Only public signatures, messages and keys are retained in new fixtures. Previous release information follows unchanged.

---

# SC-HBS research implementations v0.3.0

Complete executable local cryptographic protocols for **both SC-HBS (coded, one round) and SC-HBS-R2 (two rounds)**, based on the unchanged paper v0.35. This cumulative release adds the coded implementation and retains the v0.2 R2 code and v0.1 foundations; historical README files are `README.r2-v0.2.md` and `README.foundation-v0.1.md`. Research software, **not production-certified**.

## Offline build and validation

Linux x86_64, Rust/Cargo 1.100.1, system libcrypto (OpenSSL 3.x), SQLite 3, Python 3; no external Cargo crates. Use the uploaded standalone Rust installer if needed and set PATH to its installed bin directory. Build and verify:

```sh
cargo build --offline --locked --release --workspace
scripts/validate_coded.sh
```

This runs the workspace tests, Python differential tests, both coded public fixtures (direct and fused plus sequential paths), and the inherited R2 public fixture. `scripts/validate_r2.sh` is also retained. Test-only native and threshold secret material is generated fresh and removed; bundled fixtures contain only public released data. Detailed byte specifications: `specification/foundation.md`, `specification/r2.md`, `specification/coded.md`.

## Coded workflow

Create a **new** disposable test setup directory (never restore old trustee state). N40,t30,f10,H5,W4, four workers:

```sh
BIN=target/release/schbs-coded
$BIN dealer /tmp/coded-new 40 30 10 5 4 4
# Copy the returned authentically provisioned manifest pin.
PIN='replace_with_trusted_64_hex_digest'
python3 scripts/coded_evaluate.py "$BIN" /tmp/coded-new "$PIN" /tmp/coded-demo \
    --leaf 0 --workers 4 --last-quorum --python
```

The harness launches separate trustee processes, combines authenticated responses via three paths and independently verifies the signature in Python. Timings are local, not network latency. Choose a fresh leaf for fresh signing trials; identical current-digest retry is legal but not a fresh timing. Distinct final quorums are supported. Each trustee can receive only its own `private/i` directory. The combiner receives public files and authorized openings only.

Full reference configuration (supported, **not completely benchmarked** in this release):

```sh
$BIN dealer /tmp/coded-ref 40 30 10 10 4 4
```

This runs all 1024 coded leaf blocks, rather than the measured 32-leaf large-committee setup. It requires the complete public repository of 788,952,228 bytes under this concrete format. All leaf blocks are generated, never merely extrapolated by the executable. Do not treat the command or the exact storage formula as evidence that the full run completed. The separate H10 N4 run and sparse exact-parameter last-leaf test establish capacity and parameter functionality, not a complete large-committee benchmark.

## R2 workflow

See `README.r2-v0.2.md` for the unchanged commands, results and security boundaries. R2 still supports `dealer`, `sign1`, `prepare`, `sign2`, `combine`, `verify`. Coded CLI supports `dealer`, `sign`, `combine`, `combine-direct`, `combine-sequential`, `verify`.

## Main coded implementation decisions

- Exact Section 5 systematic mask and vector corrections. Streaming, parallel dealer. Precompute public Lagrange and direction maps; AVX2 register-mask linear maps and portable fallback. No secret-indexed field lookup tables. Native independent chain starts and OS CSPRNG. Fixed BCH instance and one addressed hash per raw field symbol.
- Optimized contiguous hash input path matches the foundation's addressed preimage; supported OpenSSL EVP for all SHA-256. No new custom hash primitive.
- Public blocks packed nine-bit with per-leaf authenticated roots and corrections. Whole relevant leaf authenticated before decode. Manifest pin trusted out of band. Trustee does not read correction tables. Public combiner authenticates distinct compatible responses before any expansion, uses same quorum across chains, optionally parallelizes expansion, then uses fused or direct interpolation and verifies the native signature.
- SQLite digest/leaf state with exclusive process lock and `synchronous=EXTRA` durable commit before derivation. Current identical digest retries reproduce the same opening, conflict or older leaf rejected. Actual process-death tests. Trusted local operator `--approve` only; no remote approval interface. Missing state fails closed.

## Observed coded results

Full 40-trustee H5 W4 setup: 34.91 s wall, peak RSS 16,068 KiB, 24,654,916 public bytes. Full N4/t3 H10 W4 setup: 111.27 s wall, peak RSS 7,732 KiB, 145,215,652 public bytes; last leaf 1023 yields valid 2,508-byte native signature. These are one setup each, four workers. Three subsequent N40 H5 online trials with optimized parallel expansion (leaves 3–5): sign phase median 130.22 ms, fused combine median 382.70 ms, direct combine median 409.30 ms, single-worker fused median 454.82 ms; end-to-end sign+fused combine median 519.28 ms (native independent verify additional). Local process startup, state commit and response I/O included in sign phase. High variance; no claim of general speedup from three trials. Public opening payload 514,800 B incl. 8-byte framing per trustee. Final native H5 signature 2,348 B; H10 2,508 B. Raw logs and earlier single-worker trials in `validation/coded/`. The isolated arithmetic speedup in v0.1 is not an end-to-end speedup. Do not directly compare to R2 H10 timings as a matched experimental comparison.

## Security limitations

Both protocols require the paper's trusted authenticated setup, durable authorization, permanent corruption and interface-locality model. Current executable is local research software: no network transport/remote provisioning, production policy, malicious rollback/cloning protection, physical power-loss validation, comprehensive fuzzing, third-party verifier execution, or formal side-channel audit. SQLite and OS locks implement tested process-crash behavior only. Best-effort clearing does not guarantee complete secret erasure. Compiler archive authenticity not yet checked against official checksum. Format version defines single-instance domain separation; do not reuse seed or sid. No proof for arbitrary SHA-256 security beyond the modeled addressed oracle. No full N40 H10 coded setup measurement yet; report separately from the fully executed R2 reference.
