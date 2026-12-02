# Artifact assembly and verification

Implementation: v0.8 only. Paper: v0.70 (unmodified).

## Source provenance

- Original implementation archive SHA-256: `264e291749c9cb61df20823fa7c6678a35842c75c1b0fe02d273ac0f0ddbe69e`. This matches the manuscript's archived fingerprint. All 12,309 original files were retained; 12,307 are byte-identical at their original paths. The two intentionally replaced files are `README.md` and `.gitignore`, whose original bytes are preserved in `README.v0.8-original.md` and `docs/gitignore.v0.8-original`.
- Original manuscript source SHA-256: `1f4ea9805d9f6dc94d1cd4aabcb979936d980c20388ed9242b121d31c0673779`. The 850 selected paper evidence, calculation, table and figure files match the source byte-for-byte; the original evidence README was renamed, and the six calculation files relocated into `analysis/`.
- The only Rust workspace is the v0.8 root workspace and its five member crates. All original Rust, Cargo and inherited executable implementation source files are unchanged. No v0.7 workspace or embedded source archive is included. Historical README files and measurements are retained only for provenance. No ELF binary or SQLite database was identified by a file-type scan.
- New material: top-level installation/reproduction README, experiment guide, current evidence README, original paper experiment-section extracts, copied network harness, single-version campaign runner, non-destructive regeneration wrapper, verification report and checksums. The table generator and raw data are unchanged.

## Executed checks

| Check | Result |
| --- | --- |
| Archived experimental table regeneration | All 11 table bodies byte-identical |
| Analytical counts | All three text outputs byte-identical |
| Storage-regime figure | Regenerated successfully; PDF binary differs from original |
| Native signature validation | 242 valid signatures; all corresponding altered messages rejected |
| Python AST syntax check | All 35 Python files parsed |
| Shell syntax checks | All 14 shell scripts passed `sh -n` |
| Benchmark runner dry runs | All five stages produced valid plans; one workspace and one build per stage |
| Source/evidence comparison | Original files checked against input ZIP archives |

## Not executed in this packaging environment

No trusted Rust/Cargo installation is on PATH. The separately supplied offline toolchain has not been independently authenticated, so it was neither executed nor bundled. Consequently the Rust build, new end-to-end smoke test and fresh performance runs were not executed here. The original implementation validation records are included, but they are not results of a new build in this environment. The fresh-result aggregation branch is supplied but has not been exercised on an actual new full campaign. The current release reuses the original v0.8 scripts and does not change the cryptographic implementation. A trusted build and smoke test remain the first acceptance checks before publishing or benchmarking.

Published full-capacity results come from v0.7; reproducing their exact table values uses the archived data. New full-capacity measurements from the sole v0.8 workspace must be reported as v0.8 and may differ. The paper remains unchanged. No public repository was created, no license was invented, and no new experimental or security claim is made.
