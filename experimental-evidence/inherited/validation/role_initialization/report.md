# Role initialization ablation — v0.7

## Scope

Source: exact v0.6 archive, role-specific repository and local IPC modifications. No change to v0.35 mathematical constructions. Final campaign on AMD EPYC 9V74, cgroup 4 CPUs / 4 GiB, OpenSSL 3.5.5, SQLite 3.46.1, Rust 1.100.1 (official archive authenticity still not established). Prefix backend. Full configuration N40 t=r30 f10 L1024 W4; smaller N8 t=r6 f2 L32 W4. Baselines are independent reproductions, not author artifacts or equal-security profiles. Haystack designated at full reference. Per-leaf and indexed PRAWNS included at N8 only. All profiles use same workload execution and worker budget, durable transactions, file outputs and native verification. The setup worker count for Haystack is one, and four for our schemes and streaming ASPEN. Final runs are separate from preliminary runs; do not combine or use historical v0.6 ratios as controlled comparisons.

## Median end-to-end online times (ms)

Five trials per mode, randomized within five blocks. Same setup for each profile, disjoint increasing leaf numbers, no state cloning. Different leaves mean actual Winternitz positions may vary. H10 final trial uses q=1023. Four worker slots. Includes application IPC/fresh process overhead, actual file operations and fsync, durable state, preparation and final native verification. Resident startup excluded, separately recorded. No WAN, no TLS. All eligible role processes started; flat and compact groups are experimental duplicates sharing the same disposable durable state, never called concurrently for a given identity. One process per trustee in deployment. Timing ranges and per-role data in the CSV and JSON files.

| H10 profile | Fresh | Light | Compact cold | Resident flat | Resident compact | Resident reverify |
|---|---:|---:|---:|---:|---:|---:|
| ASPEN streaming | 78.10 | — | 71.69 | 27.58 | 29.02 | — |
| Haystack designated | 146.63 | — | 158.28 | 57.28 | 61.45 | — |
| R2 | 161.51 | 158.18 | 153.62 | 80.21 | 77.37 | 82.97 |
| Coded | 112.13 | 108.99 | 106.64 | 68.57 | 70.93 | — |

| H5 profile | Fresh | Light | Compact cold | Resident flat | Resident compact | Resident reverify |
|---|---:|---:|---:|---:|---:|---:|
| ASPEN | 17.53 | — | 17.87 | 7.53 | 7.12 | — |
| Haystack | 39.65 | — | 46.29 | 16.55 | 22.21 | — |
| PRAWNS per-leaf | 19.47 | — | 19.20 | 8.24 | 7.59 | — |
| PRAWNS indexed normalization | 19.35 | — | 21.78 | 8.62 | 8.87 | — |
| R2 | 38.27 | 39.43 | 38.93 | 17.54 | 17.08 | 16.72 |
| Coded | 31.34 | 31.75 | 31.67 | 17.94 | 17.86 | — |

Cold mode differences are relatively small in the full online workload: process startup, filesystem sync and cryptographic work dominate. Do not rank flat vs compact warm modes based on noisy five-trial medians. Resident execution is the largest demonstrated online improvement; compact format is useful for actual capacity-independent initialization and memory. Baseline improvements are retained, and ASPEN remains fastest. PRAWNS-Lattice and FHE not measured. The baseline private-key file accesses are not cached across calls; this work does not claim optimal baseline caching. Original role semantics retained, including R2 independent gate checks. Native and threshold wire payloads unchanged; sidecar bytes are setup/storage, not online protocol payload.

## Initialization probes (microseconds)

Each probe constructs and drops a view including provision read in the same process, 200 iterations, 3 runs, median of means. Warm filesystem cache, no process launch, no state commit, not full signing. H10 full view hashes 2L-1 native tree nodes; light view removes those, compact view reads a fixed-size descriptor authenticated by a second provisioned pin. Compact R2 adds on-demand log2(L) sibling reads and hashes per gate, not per startup. See specification for exact encodings.

| Scheme | H5 full/flat | H5 light | H5 compact | H10 full/flat | H10 light | H10 compact |
|---|---:|---:|---:|---:|---:|---:|
| Coded | 20.25 | 13.71 | 11.11 | 354.79 | 88.69 | 12.21 |
| R2 | 21.91 | 12.63 | 10.98 | 356.59 | 93.38 | 10.72 |
| ASPEN | 11.49 | — | 11.50 | 33.45 | — | 11.70 |
| Haystack | 10.64 | — | 11.23 | 33.06 | — | 11.42 |

H10 median per-trustee READY startup (flat resident / compact resident) was 5.90/6.97 ms coded; 3.98/3.37 ms R2. OS startup dominates small view construction and varies. Resident RSS medians at READY for coded flat/compact 4444/4272 KiB, R2 4346/4248 KiB. These process RSS snapshots are not peak working memory, and shared library pages may be counted multiple times.

## Fixed public transcript comparison

11 randomized interleaved repetitions per mode, identical H10 released last-leaf artifacts, no private authorization. R2 prepares the exact same certified context per iteration before combination; all context/signature bytes agree. Coded uses the same openings and message.

| Scheme | Fresh combine ms | Resident reverify ms | Resident combine ms |
|---|---:|---:|---:|
| R2 | 9.909 | 5.067 | 3.420 |
| Coded | 47.853 | — | 40.604 |

R2 cache eliminates only repeated public coordinator certificate verification. Trustees continue independent checks. See fixed-context.json for individual samples and role-fixed.log for ranges.

## Full setup and storage

All four H10 setups contain all 1024 leaves and signatures at the last leaf verified independently. Measured setup (seconds): ASPEN 12.105; designated Haystack 11.809; R2 10.762; coded 118.498. One setup per profile, not setup-speedup ablation. Total public logical file bytes: ASPEN 2,556,154; Haystack 36,503,802; R2 367,624,552; coded 788,952,376. Total initial private logical file bytes: ASPEN 1,317,931,680; Haystack 659,360; R2 and coded 332,000 each. Additional compact setup data: 148 bytes public coded; 188+65536 bytes public R2; 117 bytes public baseline; 32 bytes additional trusted integrity pin per trustee (not a secret cryptographic key). Filesystem allocation separately recorded. Public correction blocks still fully authenticated and loaded for selected leaf; no fine-grained correction I/O optimization in this milestone.

## Validation and release boundary

46 Rust tests passed in final workspace; strict Clippy for core/coded/R2 and formatting pass. 230 independent Python native signature verifications and altered-message rejections; 10 final-leaf independent transcript reconstructions, 55 identical public-artifact context/signature comparisons. Adversarial local CLI tests cover compact descriptor/pin tampering, absent flat manifest, malicious gate/index/correction changes, incorrect prepared context, invalid prepare cache invalidation, no approval, replay/conflicting digest after restart, and same-context coded byte equality across modes. Inherited process-crash tests and states retained verbatim. No change to mathematical proof; concrete storage integrity and correctly provisioned additional pin required. Local IPC not a production remote service, no hardware rollback protection, no physical power-loss/side-channel certification, no external LMS binary run. Additional process-residency exposure of secrets must be controlled. No persistent SQLite connection or response-I/O removal; no claims about those optimizations. First exploratory campaign had a test-only struct construction compilation issue fixed before final build and differently scheduled small-committee participants; its separate metrics retained under preliminary, not used in final estimates. The full final campaign has empty failures.json for both datasets.

Final cumulative validation: all three hash modes (46 Rust tests each), inherited Python fixture/digest checks, new role tests and 230 new signature verifications passed (`VALIDATION_EXIT=0`). Clean archive extraction, offline build and new role tests also passed (`CLEAN_EXIT=0`). Baseline Clippy reports eight inherited warnings; strict Clippy for core/coded/R2 passes. 4,663 original files retained, 4,652 byte-identical; eleven intentional source/README changes.
