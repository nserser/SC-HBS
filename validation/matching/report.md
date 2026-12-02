# SC-HBS experimental matching — v0.5

Measured AMD EPYC 9V74, four CPU-equivalents, 4 GiB container limit; native SHA-256 LMS W4. Fresh trustee processes, authenticated files and SQLite durable state. See `environment.txt` and `../../specification/experimental-matching.md`. The three threshold baselines are independent reproductions, not authors’ binaries. Workload-matched, not security-equivalent.

## Committee sweep: H5, 32 native leaves

| N | t | Profile | Setup s | Dealer workers | Local samples | Online median ms | Range ms | Public MiB | Private MiB (initial, incl. state) | Payload KiB |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 3 | ASPEN | 0.068 | 1 | 5 | 12.56 | 11.45–15.34 | 0.071 | 3.988 | 6.50 |
| 4 | 3 | SC-HBS | 1.462 | 4 | 5 | 36.30 | 28.91–38.54 | 4.328 | 0.032 | 50.42 |
| 4 | 3 | Haystack | 0.110 | 1 | 5 | 25.75 | 24.42–31.22 | 1.057 | 0.063 | 7.56 |
| 4 | 3 | PRAWNS per leaf | 0.179 | 1 | 5 | 12.36 | 11.79–17.15 | 0.987 | 0.105 | 6.50 |
| 4 | 3 | PRAWNS indexed | 0.163 | 1 | 5 | 12.46 | 11.32–14.02 | 0.987 | 0.064 | 6.50 |
| 4 | 3 | SC-HBS-R2 | 0.139 | 4 | 5 | 30.75 | 26.55–30.94 | 2.042 | 0.032 | 53.89 |
| 8 | 6 | ASPEN | 0.133 | 1 | 7 | 21.77 | 16.50–29.00 | 0.071 | 7.977 | 12.99 |
| 8 | 6 | SC-HBS | 3.448 | 4 | 7 | 58.82 | 52.25–62.65 | 6.460 | 0.063 | 100.83 |
| 8 | 6 | Haystack | 0.200 | 1 | 7 | 40.74 | 37.58–50.05 | 1.060 | 0.126 | 15.69 |
| 8 | 6 | PRAWNS per leaf | 1.190 | 1 | 7 | 20.44 | 18.75–21.90 | 0.987 | 0.448 | 12.99 |
| 8 | 6 | PRAWNS indexed | 1.192 | 1 | 7 | 20.81 | 19.97–25.95 | 0.987 | 0.135 | 12.99 |
| 8 | 6 | SC-HBS-R2 | 0.260 | 4 | 7 | 50.17 | 45.00–55.87 | 3.032 | 0.063 | 146.54 |
| 12 | 9 | ASPEN | 0.187 | 1 | 7 | 25.69 | 23.77–28.85 | 0.071 | 11.965 | 19.49 |
| 12 | 9 | SC-HBS | 4.665 | 4 | 7 | 71.17 | 66.45–86.21 | 8.591 | 0.095 | 151.25 |
| 12 | 9 | Haystack (designated) | 0.276 | 1 | 7 | 61.15 | 48.70–68.60 | 1.063 | 0.188 | 24.37 |
| 12 | 9 | PRAWNS per leaf | 10.010 | 1 | 7 | 32.33 | 31.46–35.22 | 0.987 | 2.874 | 19.49 |
| 12 | 9 | PRAWNS indexed | 9.998 | 1 | 7 | 35.07 | 30.55–38.33 | 0.987 | 0.272 | 19.49 |
| 12 | 9 | SC-HBS-R2 | 0.340 | 4 | 7 | 67.93 | 63.81–76.05 | 4.023 | 0.095 | 278.81 |
| 16 | 12 | ASPEN | 0.502 | 1 | 7 | 33.29 | 29.25–37.53 | 0.071 | 15.954 | 25.98 |
| 16 | 12 | SC-HBS | 5.813 | 4 | 7 | 110.62 | 94.34–126.17 | 10.723 | 0.126 | 201.67 |
| 16 | 12 | Haystack (designated) | 0.388 | 1 | 7 | 61.52 | 59.38–65.03 | 1.066 | 0.251 | 33.62 |
| 16 | 12 | PRAWNS per leaf | 86.441 | 1 | 7 | 90.13 | 80.00–106.74 | 0.987 | 27.395 | 25.98 |
| 16 | 12 | PRAWNS indexed | 86.165 | 1 | 7 | 91.27 | 84.28–103.34 | 0.987 | 1.099 | 25.98 |
| 16 | 12 | SC-HBS-R2 | 0.513 | 4 | 7 | 83.21 | 74.35–99.33 | 5.013 | 0.126 | 448.90 |
| 24 | 18 | ASPEN | 0.533 | 1 | 7 | 49.11 | 46.59–67.23 | 0.071 | 23.931 | 38.97 |
| 24 | 18 | SC-HBS | 10.467 | 4 | 7 | 132.46 | 123.44–153.30 | 14.986 | 0.189 | 302.50 |
| 24 | 18 | Haystack (designated) | 0.548 | 1 | 7 | 90.96 | 84.15–95.32 | 1.071 | 0.377 | 53.81 |
| 24 | 18 | SC-HBS-R2 | 0.852 | 4 | 7 | 138.45 | 127.48–214.42 | 6.993 | 0.189 | 899.19 |
| 40 | 30 | ASPEN | 1.223 | 1 | 7 | 63.82 | 60.93–81.33 | 0.071 | 39.884 | 64.95 |
| 40 | 30 | SC-HBS | 15.872 | 4 | 7 | 202.22 | 183.48–217.80 | 23.513 | 0.315 | 504.17 |
| 40 | 30 | Haystack (designated) | 0.877 | 1 | 7 | 141.32 | 133.05–156.04 | 1.083 | 0.628 | 100.93 |
| 40 | 30 | SC-HBS-R2 | 1.114 | 4 | 7 | 215.76 | 206.74–220.58 | 10.954 | 0.315 | 2269.28 |

## Fixed-quorum capacity experiments

| Profile | N | Native leaves | Completed / requested | Last leaf |
|---|---:|---:|---:|---:|
| Haystack | 4 | 1024 | 32/32 | 124 |
| ASPEN | 4 | 32 | 32/32 | 31 |
| SC-HBS | 4 | 32 | 32/32 | 31 |
| Haystack | 4 | 32 | 8/32 | 28 |
| PRAWNS per leaf | 4 | 32 | 32/32 | 31 |
| SC-HBS-R2 | 4 | 32 | 32/32 | 31 |
| Haystack | 8 | 1024 | 32/32 | 868 |
| Haystack | 8 | 32 | 2/32 | 28 |

Equal initial capacity for any one coalition differs from equal total signature budget. The selected N8 H5 Haystack coalition has two leaves; the minimum across all 28 coalitions is one. H10 rounds up the required native capacity to an allowed LMS height.

## Full reference N40, t=r30, f10, H10, 1024 leaves

| Profile | Run | Setup s | Dealer workers | Peak RSS MiB | Public MiB | Private MiB incl. state | Median local ms | Samples | Payload KiB |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ASPEN (stream) | ref-all | 9.237 | 4 | 14.61 | 2.438 | 1256.876 | 66.52 | 7 | 64.95 |
| SC-HBS | ref-all | 788.011 | 4 | 16.81 | 752.403 | 0.315 | 236.20 | 7 | 504.17 |
| Haystack (designated) | ref-all | 23.909 | 1 | 46.29 | 34.813 | 0.628 | 134.85 | 7 | 105.62 |
| SC-HBS-R2 | ref-all | 46.033 | 4 | 10.45 | 350.531 | 0.315 | 224.92 | 7 | 2266.46 |
| SC-HBS-R2 | ref-r2 | 28.103 | 4 | 10.59 | 350.531 | 0.315 | 226.78 | 7 | 2271.15 |

All four feasible reference campaign profiles have recorded results.
Haystack is designated-coalition only. PRAWNS is excluded by preflight resource limits: even indexed logical replicated-key storage at N40 is about 758 GiB, and the per-leaf representation scales by 1024. This is a bound on the represented profile, not all threshold PRFs.

## Role-specific reference timings

| Profile | Run | Phase 1 ms | Prepare ms | Phase 2 ms | Combine ms | Verify ms | Trustee 1 median ms | Trustee 2 median ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| ASPEN (stream) | ref-all | 61.92 | 0.00 | 0.00 | 4.04 | 3.16 | 7.46 | — |
| SC-HBS | ref-all | 79.05 | 0.00 | 0.00 | 151.79 | 4.46 | 9.51 | — |
| Haystack (designated) | ref-all | 64.51 | 4.07 | 62.53 | 4.45 | 3.33 | 7.67 | 7.32 |
| SC-HBS-R2 | ref-all | 72.55 | 11.18 | 122.39 | 17.72 | 3.80 | 8.55 | 15.09 |
| SC-HBS-R2 | ref-r2 | 71.26 | 11.32 | 126.56 | 19.10 | 3.54 | 8.88 | 15.90 |

Independent component medians need not sum to median online wall time. Standalone verify is additional and excluded from online timing; combiner itself also checks native validity.

## Transport emulation

| Run | Profile | RTT ms | Link Mbps | Samples | Median online ms | Min–max ms |
|---|---|---:|---:|---:|---:|---:|
| n4 | ASPEN | 0 | 1000 | 3 | 15.70 | 15.54–18.97 |
| n4 | ASPEN | 20 | 100 | 3 | 38.76 | 35.55–40.37 |
| n4 | ASPEN | 80 | 100 | 3 | 97.37 | 97.32–97.65 |
| n4 | ASPEN | 200 | 20 | 3 | 222.06 | 219.53–225.00 |
| n4 | SC-HBS | 0 | 1000 | 3 | 34.41 | 33.32–34.98 |
| n4 | SC-HBS | 20 | 100 | 3 | 56.94 | 55.63–61.89 |
| n4 | SC-HBS | 80 | 100 | 3 | 123.34 | 116.58–123.96 |
| n4 | SC-HBS | 200 | 20 | 3 | 247.05 | 245.36–249.67 |
| n4 | Haystack | 0 | 1000 | 3 | 34.04 | 33.47–36.64 |
| n4 | Haystack | 20 | 100 | 3 | 73.20 | 70.88–73.46 |
| n4 | Haystack | 80 | 100 | 3 | 199.60 | 197.62–200.68 |
| n4 | Haystack | 200 | 20 | 3 | 441.13 | 437.49–446.34 |
| n4 | PRAWNS per leaf | 0 | 1000 | 3 | 16.68 | 16.05–20.44 |
| n4 | PRAWNS per leaf | 20 | 100 | 3 | 37.06 | 36.59–41.00 |
| n4 | PRAWNS per leaf | 80 | 100 | 3 | 96.69 | 96.49–101.21 |
| n4 | PRAWNS per leaf | 200 | 20 | 3 | 220.46 | 219.22–221.19 |
| n4 | PRAWNS indexed | 0 | 1000 | 3 | 16.82 | 16.29–17.72 |
| n4 | PRAWNS indexed | 20 | 100 | 3 | 36.56 | 36.02–40.12 |
| n4 | PRAWNS indexed | 80 | 100 | 3 | 98.90 | 98.01–101.37 |
| n4 | PRAWNS indexed | 200 | 20 | 3 | 227.60 | 220.22–228.28 |
| n4 | SC-HBS-R2 | 0 | 1000 | 3 | 32.84 | 32.27–41.44 |
| n4 | SC-HBS-R2 | 20 | 100 | 3 | 82.39 | 77.76–85.74 |
| n4 | SC-HBS-R2 | 80 | 100 | 3 | 203.13 | 202.18–205.34 |
| n4 | SC-HBS-R2 | 200 | 20 | 3 | 448.64 | 447.28–451.13 |
| n8 | ASPEN | 0 | 1000 | 3 | 29.27 | 25.30–32.98 |
| n8 | ASPEN | 20 | 100 | 3 | 48.63 | 46.00–48.66 |
| n8 | ASPEN | 80 | 100 | 3 | 114.52 | 107.62–131.33 |
| n8 | ASPEN | 200 | 20 | 3 | 233.24 | 226.58–234.23 |
| n8 | SC-HBS | 0 | 1000 | 3 | 64.45 | 58.78–65.67 |
| n8 | SC-HBS | 20 | 100 | 3 | 86.49 | 79.89–208.51 |
| n8 | SC-HBS | 80 | 100 | 3 | 142.52 | 140.53–159.50 |
| n8 | SC-HBS | 200 | 20 | 3 | 274.77 | 270.60–276.76 |
| n8 | Haystack | 0 | 1000 | 3 | 63.20 | 53.62–70.81 |
| n8 | Haystack | 20 | 100 | 3 | 94.74 | 93.05–103.37 |
| n8 | Haystack | 80 | 100 | 3 | 222.92 | 218.83–245.06 |
| n8 | Haystack | 200 | 20 | 3 | 464.51 | 463.24–465.46 |
| n8 | PRAWNS per leaf | 0 | 1000 | 3 | 27.92 | 27.88–28.66 |
| n8 | PRAWNS per leaf | 20 | 100 | 3 | 48.49 | 45.70–48.68 |
| n8 | PRAWNS per leaf | 80 | 100 | 3 | 107.48 | 107.34–110.39 |
| n8 | PRAWNS per leaf | 200 | 20 | 3 | 235.75 | 231.87–238.66 |
| n8 | PRAWNS indexed | 0 | 1000 | 3 | 25.90 | 24.91–46.65 |
| n8 | PRAWNS indexed | 20 | 100 | 3 | 52.10 | 49.82–64.64 |
| n8 | PRAWNS indexed | 80 | 100 | 3 | 115.63 | 114.02–116.07 |
| n8 | PRAWNS indexed | 200 | 20 | 3 | 230.08 | 228.76–232.19 |
| n8 | SC-HBS-R2 | 0 | 1000 | 3 | 57.68 | 56.38–63.83 |
| n8 | SC-HBS-R2 | 20 | 100 | 3 | 104.46 | 103.07–110.31 |
| n8 | SC-HBS-R2 | 80 | 100 | 3 | 227.66 | 224.84–228.43 |
| n8 | SC-HBS-R2 | 200 | 20 | 3 | 474.31 | 473.00–477.36 |
| ref-all | ASPEN (stream) | 0 | 1000 | 3 | 94.67 | 91.47–95.12 |
| ref-all | ASPEN (stream) | 20 | 100 | 3 | 112.85 | 111.29–116.90 |
| ref-all | ASPEN (stream) | 80 | 100 | 3 | 176.68 | 171.97–187.78 |
| ref-all | ASPEN (stream) | 200 | 20 | 3 | 297.26 | 296.91–302.43 |
| ref-all | SC-HBS | 0 | 1000 | 3 | 289.91 | 258.13–306.43 |
| ref-all | SC-HBS | 20 | 100 | 3 | 293.83 | 241.99–305.32 |
| ref-all | SC-HBS | 80 | 100 | 3 | 336.21 | 304.25–347.75 |
| ref-all | SC-HBS | 200 | 20 | 3 | 486.07 | 469.80–518.62 |
| ref-all | Haystack (designated) | 0 | 1000 | 3 | 219.05 | 197.50–222.27 |
| ref-all | Haystack (designated) | 20 | 100 | 3 | 235.22 | 231.46–240.73 |
| ref-all | Haystack (designated) | 80 | 100 | 3 | 360.21 | 349.46–411.87 |
| ref-all | Haystack (designated) | 200 | 20 | 3 | 618.67 | 592.97–648.12 |
| ref-all | SC-HBS-R2 | 0 | 1000 | 3 | 288.72 | 282.09–297.23 |
| ref-all | SC-HBS-R2 | 20 | 100 | 3 | 343.70 | 331.00–348.99 |
| ref-all | SC-HBS-R2 | 80 | 100 | 3 | 466.17 | 460.65–485.37 |
| ref-all | SC-HBS-R2 | 200 | 20 | 3 | 724.28 | 719.49–724.78 |

Application-level delay and rate shaping over actual loopback TCP transfers; independent link budgets, round barriers. No kernel netem, shared uplink, actual remote service, TLS, loss or congestion. This is synthetic transport emulation, not real WAN performance.

## Experimental gates and limits

- One setup per profile; small repeated signing samples. No statistical significance claims. Setup worker counts differ and are explicitly recorded. No forced cache eviction.
- Generic authenticated repository wrapper does not add individual opening authentication or change baseline cryptographic proofs. Same transactional technology but different authorization semantics. All processes share the same OS identity.
- PRAWNS indexed and independent per-leaf profiles are separate; indexed normalization does not establish a stateful security theorem. No PRAWNS-Lattice concrete parameterization or GPU/FHE reproduction.
- Independent Python native signature and selected transcript verification is not external author validation or a security audit. No malicious snapshot rollback, physical power-loss, production approval, constant-time certification or real network services. Rust distribution authenticity remains externally unverified.
- Report all measurements, including favorable baseline results. Paper v0.35 unchanged.

Raw JSON and released public artifacts: `runs/`. CSVs are generated by `scripts/matched_summary.py`.
