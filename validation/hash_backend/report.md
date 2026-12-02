# Hash backend optimization — measured results

All measurements in this release: AMD EPYC 9V74, 4 CPU-equivalents, 4 GiB cgroup memory, OpenSSL 3.5.5, Rust 1.100.1. Same local process/disk-backed harness as v0.5. Backend toggles within the same v0.6 binary; random setup independent per run. One setup per mode/profile, five online trials at H5 and seven at H10. No WAN experiment in this single-axis release.

## Matched H5 ablation (N=40,t=30,W4)

| Scheme | Setup legacy/fetched/prefix (s) | Online legacy/fetched/prefix (ms) | Combine legacy/fetched/prefix (ms) |
|---|---:|---:|---:|
| aspen-stream | 0.661 / 0.474 / 0.534 | 79.905 / 69.955 / 65.894 | 4.490 / 4.160 / 4.254 |
| haystack-designated | 0.942 / 0.490 / 0.490 | 138.018 / 137.233 / 162.831 | 4.400 / 4.322 / 5.142 |
| r2 | 1.910 / 0.573 / 0.471 | 215.979 / 175.675 / 167.247 | 15.931 / 10.612 / 8.758 |
| coded | 19.912 / 5.330 / 3.706 | 297.641 / 124.220 / 109.353 | 223.929 / 59.038 / 44.844 |

## H5 N8 baseline acceleration

| Scheme | Setup legacy/fetched/prefix (s) | Online legacy/fetched/prefix (ms) |
|---|---:|---:|
| aspen | 0.107 / 0.228 / 0.113 | 21.086 / 21.959 / 19.963 |
| haystack | 0.206 / 0.115 / 0.119 | 42.966 / 39.876 / 38.819 |
| prawns | 1.303 / 0.590 / 0.529 | 19.802 / 22.013 / 21.345 |
| prawns-indexed | 1.329 / 0.537 / 0.559 | 21.962 / 22.937 / 19.595 |
| r2 | 0.323 / 0.137 / 0.107 | 52.694 / 43.352 / 54.270 |
| coded | 3.861 / 1.084 / 0.734 | 55.024 / 36.381 / 35.359 |

## Complete optimized H10 N40, t=30, 1024 leaves

| Scheme | Setup s | Online median ms | Range ms | Combine ms | Public MiB | Private MiB |
|---|---:|---:|---:|---:|---:|---:|
| aspen-stream | 9.575 | 60.864 | 55.784–65.505 | 3.889 | 2.438 | 1256.876 |
| haystack-designated | 10.701 | 131.557 | 121.003–188.510 | 3.920 | 34.813 | 0.628 |
| r2 | 11.396 | 154.790 | 153.049–163.286 | 9.002 | 350.531 | 0.315 |
| coded | 123.759 | 110.132 | 97.021–121.197 | 48.157 | 752.403 | 0.315 |

Full coded setup has all 1024 leaf blocks, independent final-leaf reconstruction. All four full-reference setups completed. PRAWNS excluded by inherited resource guard at N40; Haystack designated coalition; dealer worker counts differ (Haystack one, others four). No matched full-capacity legacy run. Historical v0.5 reference results retained but not controlled speedup denominators. Local wall times include process startup, file I/O, durable state, public combine and verification in combine; no TLS or network.

## Fixed public-artifact ablation (9 interleaved trials per mode/profile)

```
coded legacy 9 median=139.051 ms range=127.070..161.577
coded fetched 9 median=56.819 ms range=50.400..65.629
coded prefix 9 median=40.618 ms range=38.536..46.819
r2 legacy 9 median=16.780 ms range=16.248..24.758
r2 fetched 9 median=11.542 ms range=10.881..13.641
r2 prefix 9 median=10.737 ms range=10.046..14.109
native legacy 9 median=298.172 ms range=282.438..313.689
native fetched 9 median=96.232 ms range=94.534..105.320
native prefix 9 median=96.420 ms range=94.525..110.317
PASS: all 81 fixed-artifact checks, identical bytes
```

## SIMD multi-buffer prototype (ns per independent digest)

| Input | EVP in MB8 experiment | AVX2 8 lanes | EVP in MB16 experiment | AVX512F 16 lanes |
|---|---:|---:|---:|---:|
| 104 B | 58.30 | 62.12 | 59.99 | 48.00 |
| 108 B | 58.71 | 61.67 | 58.85 | 47.22 |
| 204 B | 131.58 | 188.51 | 132.01 | 138.37 |
| 332 B | 204.17 | 296.83 | 228.97 | 233.11 |

AVX2 did not beat EVP. AVX512F showed a modest benefit for short suffixes and no benefit for longer suffixes in this experiment. Prefix initialization excluded from timed loops, padding/transposition and full output included. Synthetic public equal-length jobs, no claim of protocol speedup. Custom prototype not integrated; EVP remains default for security and portability. Both passed independent full digest checks vs EVP, 68,864 and 137,728 respectively. ISA-L unavailable locally and DNS blocked.

## Validation

45 Rust tests passed for each backend. Inherited full workspace validation passed again for prefix, including Python arithmetic, BCH, RFC root and all retained public transcript fixtures. 5,601 full SHA-256 vectors for each of legacy/fetched/prefix/capability-masked x86 prefix matched independent hashlib (22,404 comparisons). 81 fixed-artifact checks, 178 fresh public signatures across 34 completed setup/profile records independently verified and altered messages rejected. No claim of formal verification, side-channel audit, official compiler checksum verification, production readiness, or security-equivalent baseline comparison. Strict Clippy passed for core/coded/R2; full workspace strict Clippy reports inherited baseline lints, retained in strict-clippy.txt. Source preservation and clean-build results in release logs.

## Decision

GO fetched EVP and public-prefix reuse. HOLD production SIMD engine (vetted library, exact-output tests and real workload measurement needed). No changes to protocol semantics, QROM logical query counts, signature sizes, communication or storage formats. Next single-axis optimization: role initialization/immutable repository views, then coded direction maps and R2 receipt profile.
