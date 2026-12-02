# Coded v0.3 validation scope

Paper v0.35 Section 5 was checked byte-for-byte against the archived LaTeX source. All inherited R2 and foundation code/tests/fixtures retained. Changed inherited files: workspace Cargo.toml, Cargo.lock, README.md (historical README saved). No paper changes.

## Measured setup runs (complete repositories)

| N/t/f | Native height | Leaves | Workers | Wall s | Max process RSS KiB | Public bytes |
|---|---:|---:|---:|---:|---:|---:|
| 40/30/10 | 5 | 32 | 4 | 34.91 | 16068 | 24654916 |
| 4/3/1 | 10 | 1024 | 4 | 111.27 | 7732 | 145215652 |

Both use W4, 256-bit hash/label/seed, the same GF512 and shortened BCH. The full N40/H10 reference setup was NOT generated. Format size 788952228 B is calculated, not measured. The test-only exact N40/H10 last-leaf test builds the full native tree but only one coded block; verifies actual 2508-byte signature with two quorums. It emits no deployable sparse manifest. This is a separate functionality test, not the complete reference benchmark. No full-capacity timing claim.

## Local online trials, N40/H5 W4

Final build, leaves 3–5; initial leaves 0–2 were measured before parallel public expansion was added. See individual JSON files. Four worker local signing processes, native signature 2348 B. No remote transport. Median sign wall 130.224 ms; individual trustee process median 16.512 ms; parallel fused combine 382.695 ms; parallel direct 409.305 ms; one-worker fused 454.822 ms. Median same-trial sign+fused total 519.281 ms. Independent native verify median 7.428 ms. All modes byte-identical. Variable timings, not matched cross-scheme evidence or conclusive end-to-end optimization benefit. H10/N4 last leaf public fixture signature 2508 B. Python independently authenticated openings and performed direct and fused computations for six N40 trials and one N4 trial.

## Tests

33 top-level Rust tests passed (including 2 inherited and coded crash child harnesses); 8 coded tests: raw preimage equivalence, public linear maps, crash-before/after commit, exact N40/H10 last-leaf sparse test, malformed parser samples, complete adversarial protocol, width/cross-setup. Actual concurrent two-process conflict test: exactly one authorized output. 10,000 deterministic malformed parser samples (not coverage-guided fuzz). Inherited 17 foundation and 8 R2 tests passed. Rustfmt and Clippy-driver workspace check with warnings denied passed. Independent differential checker initially invoked before release schbs-cli executable existed (FileNotFoundError); complete build precedes checker in release validation script. No result from that initial invocation counted as pass.

## Unresolved gates

Full N40/H10 preprocessing benchmark, independent external LMS verifier, systematic network and hardware testing, hardware-backed nonrollback state, secure remote provisioning, production approval policy, side-channel audit, comprehensive fuzzing and official Rust installer checksum. Research prototype only. No claim of production security or formally verified SHA-256 realization. Both constructions and the paper remain unchanged.

Clean extraction: scripts/validate_coded.sh exited 0; all workspace tests, foundation differential checks, both coded fixtures via all three paths, and inherited R2 fixture passed. The source archive was then repacked only to add the validation logs and summary.
