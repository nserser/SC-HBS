# SC-HBS implementation foundation v0.1.0

**Status: validated research foundation, NOT a complete threshold signature implementation or production signer.**

Mathematical reference: *Preprocessing and Interaction in Stateful Threshold Hash-Based Signatures*, cumulative v0.35. This workspace implements shared foundations for both SC-HBS and SC-HBS-R2; no paper theorem, oracle schedule, or signing protocol has been changed. Exact paper archive SHA-256: `6f4516ddff97b3931ac8789470644886ec63cf4b8fc799b8731377fdca7c0114`.

## Build and validate

Requirements: Linux, Rust/Cargo (tested with the supplied 1.100.1 x86_64 toolchain), system OpenSSL libcrypto 3.x and Python 3. No remote Cargo dependencies. The Rust executable dynamically links libcrypto and uses Linux getrandom. Set PATH to the installed Rust `bin` directory if necessary.

```sh
cargo build --offline --locked --release --workspace
cargo test --offline --locked --release --workspace
python3 tests/differential.py
cargo run --offline --locked --release -p schbs-core --example kernels
# Or run scripts/validate.sh for the complete sequence.
```

The `schbs-cli verify PK MESSAGE SIG` command verifies native LMS only. Exit code 0 and `VALID` mean accepted; nonzero means rejected/error. Example (public, intentionally insecure fixture keys):

```sh
target/release/schbs-cli verify test-vectors/w4/pk.bin test-vectors/w4/msg.bin test-vectors/w4/sig.bin
```

The CLI also supports `rfc-root`, `vectors`, `f9-table` and `fixture WIDTH DIRECTORY`. `fixture` uses public deterministic secrets for interoperability tests only; **never use its key for signing real data**. This is not a stateful private-key signer. The Rust library's `DealerLeaf` is a private dealer-workspace primitive, not an authorization interface. `serialize_signature` assembles an already reconstructed native cut, and does not authorize anything.

## Modules

- `hash`: supported OpenSSL EVP SHA-256 through a small reviewed-shape FFI, thread-local contexts, Linux blocking getrandom, constant-time byte comparison, best-effort cleanse.
- `field`: canonical GF(2^9) and GF(2^256) representations, fixed-iteration portable arithmetic, runtime-checked x86 PCLMULQDQ acceleration, public-point Lagrange weights with batch inversion.
- `bch`: deterministic [490,256,>=57] shortened BCH encoder; cached packed generator and public code-column supports; Vandermonde directions.
- `lms`: native RFC 8554 N32/M32 LMS and LM-OTS profiles, checksum and digest, chain generation, public tree, paths, native serialization and strict verification. All four Winternitz widths; verifier supports RFC heights 5/10/15/20/25. Actual tests cover h=5 signatures and h=10 RFC root generation, not all large heights.
- `domains`: concrete disjoint, fixed-arity threshold hash domains for both profiles; the concrete configured index ranges must still be enforced at the protocol boundary.
- `encoding`, `params`: field padding, packed 9-bit serialization, validated committee parameters (numerical honest availability required by this implementation profile).
- `sharing`: systematic correction interpolation and direct/fused coded reconstruction arithmetic; no authentication checks inside this low-level kernel.
- `state`: pure authorization transition functions only, no durable storage or release of secrets.
- `reference/reference.py`: independently implemented Python integer-polynomial arithmetic, Rabin irreducibility test, BCH construction, native LMS generation/verification; not constant-time or suitable for secrets.

See `specification/foundation.md` for precise byte conventions and the implementation boundary. `test-vectors/` contains public vectors. `validation/` contains actual build, test, static lint and microkernel results and the toolchain/source identifiers.

## Security and efficiency decisions

Use the supported EVP interface rather than a handwritten SHA-256 or deprecated low-level SHA API. Do not fetch unreviewed crates just to make an offline build work. Use per-thread digest contexts and native stack chain inputs. Seed native chains with OS CSPRNG output in one bulk request per leaf; do not silently substitute an unproved seeded database. Use fixed-loop field multiplication, no secret-indexed field tables. The optimized GF(2^256) backend uses carry-less multiplication and sparse fixed reduction, with a portable fallback. Use batch inversion for public coefficients, packed public storage, and the fused reconstruction kernel only after authentication. Public BCH artifacts can be cached without secret-dependent lookup. No claim is made that these choices are universally optimal or certified constant-time.

## Validation and limitations

17 Rust integration tests, exhaustive 262,144 GF(512) multiplication checks in Python, 2,048 Rust accelerated/portable GF(2^256) comparisons plus 64 independent Python polynomial products, inverse/embedding/checksum tests, BCH certificates, byte-identical independently generated native LMS fixtures for four widths, known RFC Appendix F height-10 public key, and malformed native signature rejection. Clippy check and rustfmt check completed. These are correctness evidence, not proof of protocol security or side-channel freedom.

The kernel example gives local illustrative arithmetic timings, not dealer/trustee/combiner benchmarks. No full threshold dealer, receipt validation, certificate processing, authenticated repository or Merkle multiproof, durable transactional backend, network service, crash-recovery or production rollback protection is implemented yet. State transitions cannot authorize release until a future service binds them to durable commit. The whole scheme must not be used for real signing until the next protocol and engineering gates pass. No external LMS implementation (e.g. Cisco) was executed; standard-vector and independent Python checks are the current interoperability evidence. The supplied toolchain archive was used successfully but its official checksum/signature could not be authenticated; verify before a release build. Do not distribute real keys or secrets generated with an unverified build.

Next implementation milestone: full R2 reference backend, including receipt key generation and verification, authenticated tag trees/multiproofs, immutable authenticated repository, durable state and complete two-phase protocol. Then implement the coded protocol on the same foundation. Freeze all implemented byte conventions unless a documented correctness/security issue warrants a versioned change.
