# v0.4 baseline pilot — actual execution

AMD EPYC 9V74, five visible logical CPUs, cgroup quota four CPU-equivalents; sequential one-worker trials, Rust 1.100.1, OpenSSL 3.5.5. Fresh final-code runs; 32 native leaves, W4. One setup, 3 online samples per threshold profile (native one). Online = sum of phase1/prepare/phase2/combine, including native verification inside combine; separate verification additional. Baseline arrays in memory; our repositories on disk. No cross-profile performance ranking.

| Profile | Setup ms | Median online ms | Public bytes | Private crypto bytes |
|---|---:|---:|---:|---:|
| aspen-4 | 24.17 | 2.19 | 70680 | 4116480 |
| aspen-8 | 62.44 | 2.85 | 70680 | 8232960 |
| coded-4 | 4093.60 | 39.32 | 4538148 | 128 |
| coded-8 | 8194.30 | 73.77 | 6773348 | 256 |
| haystack-4 | 80.54 | 4.83 | 1107256 | 128 |
| haystack-8 | 149.27 | 8.49 | 1110328 | 256 |
| native-4 | 11.82 | 0.81 | 56 | 32 |
| native-8 | 10.62 | 0.71 | 56 | 32 |
| prawns-4 | 133.96 | 2.77 | 1031192 | 40960 |
| prawns-8 | 1148.82 | 8.12 | 1031192 | 294912 |
| prawns-indexed-4 | 135.17 | 2.59 | 1031192 | 1280 |
| prawns-indexed-8 | 1116.74 | 9.24 | 1031192 | 9216 |
| r2-4 | 308.55 | 16.07 | 2141356 | 128 |
| r2-8 | 531.26 | 37.28 | 3179692 | 256 |

39 Rust tests passed (33 inherited, 6 new); inherited Python differential and full public transcript checks passed. All 38 pilot signatures independently verified; all modified messages rejected. Rustfmt passed for new crate. Initial standalone differential invocation before full release build failed because schbs-cli executable was absent; full workspace build corrected it and all checks passed. Raw CSV and time -v logs included. Resource and security limitations are in specification/baselines.md.

Clean extraction: initial invocation failed because Python ZIP extraction does not preserve executable permissions. Invoking inherited validation via sh fixes the issue without modifying inherited scripts. Clean build and all validations passed (exit 0).
