# SC-HBS v0.36 experimental evidence

## Provenance and reproduction

The paper preserves the mathematical contents of v0.35. `inherited/` contains the exact selected raw measurements/reports/specifications copied from the supplied v0.8 archive; `new/` contains fresh v0.8 fixed-quorum capacity and resident network-emulation experiments, public native signatures and raw per-trial metrics. No private setup, state database or private key is retained. The complete implementation (including all tests, old public artifacts and inherited benchmark scripts) is distributed separately as `SC_HBS_Implementation_Dealer_Arithmetic_v0.8_Source.zip`. `fingerprints.txt` identifies the original paper and implementation archives and executable binaries; `environment-new.txt` records the new environment. The 43 crate/manifest files of the build workspace were checked byte-for-byte against the supplied archive before the offline release build. A supplied offline Rust compiler was used without independent official authenticity verification.

From the paper source directory, run `python3 experimental-evidence/generate_tables.py` to regenerate the 11 LaTeX measured tables. `python3 experimental-evidence/verify_new.py /path/to/schbs-v0.8` rechecks every new native signature and altered-message rejection. The included `new-verification.txt` records the successful check. This verifier is independent Python code from the implementation, not an external author's LMS implementation. The capacity experiment also checked each final public transcript with the existing implementation test scripts, with output recorded in `transcript-check.txt`. All new runs finished; no failed configurations were dropped. H5 Haystack capacity exhaustion is explicitly retained as an outcome rather than counted as a failure. The first attempted full H10 new resident latency launch did not run (interactive streaming unavailable); we deliberately report the completed H5 campaign instead, with historical H10 emulation separately. No inferred H10 optimized network measurements are presented.

## Commands for the new experiments

Copy `paper_network.py` into the implementation `scripts/` directory. From a clean extraction of v0.8, use a verified compatible compiler and OpenSSL/SQLite development libraries, then:

```sh
export SCHBS_HASH_BACKEND=prefix
export SCHBS_DEALER_ARITHMETIC=gfni
export SCHBS_DEALER_DIRECTION=factor
cargo build --offline --locked --release --workspace
python3 scripts/matched_evaluate.py /tmp/fixed8-new-h5 --n 8 --height 5 --schemes aspen coded r2 prawns prawns-indexed haystack --fixed-quorum --trials 32 --check-transcript
python3 scripts/matched_evaluate.py /tmp/fixed8-new-h10 --n 8 --height 10 --schemes haystack --fixed-quorum --trials 32 --check-transcript
python3 tests/role_public.py /tmp/fixed8-new-h5 /tmp/fixed8-new-h10
mkdir /tmp/network-h5
for scheme in aspen-stream coded haystack-designated r2; do
  python3 scripts/paper_network.py /tmp/network-h5/$scheme --scheme "$scheme"
done
```

The GFNI/factor options affect only coded dealer arithmetic. The hash mode is matched across schemes; baseline algorithms are unchanged. Use compatible hardware or the portable fallback; timing results will differ. Four online workers are used and setup workers recorded, with Haystack single-worker. Each output directory must be new, and private temporary setups must be protected during runs. Do not deploy research provisioning/state. Resident timing excludes startup, while authorization, I/O, synchronization and final native verification remain. All trials use distinct monotonically increasing leaf indices; no private state restoration or replay is used. Network emulation is independent per-link application-level delay/rate shaping over loopback TCP, not a real WAN. One independent setup per scheme and three emulation observations per setting do not establish statistical significance. See Appendix I for full methodology and comparison boundaries.

## Targeted functionality tests

The four inherited end-to-end tests were rerun with the same environment variables. `targeted-tests.log` records their passing results. Commands: `cargo test --offline --locked --release -p schbs-coded --test end_to_end full_protocol_adversarial -- --nocapture` and the same command for `-p schbs-r2` with each of `full_protocol_adversarial`, `reference_committee_h5`, and `mixed_receipts_with_r_greater_than_t`. These check concrete eligible quorum changes, not a liveness theorem.

## Remaining publication-strength experiments (not measured)

1. Acquire the original ASPEN/Haystack/PRAWNS artifacts and full final ASPEN spec; repeat matched comparisons without adding absent security mechanisms to baselines. Include PRAWNS-Lattice and FHE when actual implementation, parameters, security and workload can be mapped fairly.
2. Repeat independent full H10 setups, randomize scheme order, measure both same-worker and best-tuned implementations, control CPU pinning/frequency, report distributions and confidence intervals. Add a modern resident H10 WAN campaign and a shared-uplink model; do not extrapolate H5 absolute times.
3. Evaluate quorum replacement/participation slack and malicious invalid contributions in a controlled harness, retaining the actual model and authorized-state semantics. Measure successful compatible contexts separately from aborts, never claim guaranteed output or safe same-leaf recovery.
4. Measure practical I/O (bytes actually read, page faults, cold vs warm storage), peak trustee/combiner memory and setup parallel scaling. Include independent public repository replica and download costs, and repeated long-lived state growth. Do not equate cryptographic seed length with all operational protected storage.
5. Benchmark the analytically defined internal full-field ablation only if it can be implemented with matched functionality and correctness; the current 88% comparison is analytical, not a timing experiment. A real independent LMS verifier and machine-code side-channel review remain valuable.

The measured comparisons are workload-matched, not security-equivalent. No proof, novel construction or baseline security upgrade is inferred from measurement. No new SOTA claim is made; baseline descriptions and bibliographic references are inherited from v0.35 and the supplied implementation documentation. Source-text/author artifact acquisition was not completed in this revision.
