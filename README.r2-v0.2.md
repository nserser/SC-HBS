# SC-HBS-R2 research implementation v0.2.0

Complete R2 cryptographic protocol and durable local trustee implementation, based on the unchanged SC-HBS paper v0.35, Section 6 and Appendices F–G. The shared v0.1 foundation remains in this workspace; see `README.foundation-v0.1.md` for its historical validation. SC-HBS (coded) full protocol remains to be implemented. **Research software, not production-certified.**

## Build and validate

Linux x86_64, Rust/Cargo 1.100.1 (the uploaded standalone installer was used), system OpenSSL libcrypto 3.x, SQLite 3, Python 3. No external Rust crates or network downloads. If needed, put the installed Rust `bin` directory on PATH.

```sh
cargo build --offline --locked --release --workspace
cargo test --offline --locked --release --workspace
python3 tests/differential.py
scripts/validate_r2.sh
```

The inherited `scripts/validate.sh` also runs the original microkernel benchmark. `scripts/validate_r2.sh` additionally verifies the public full-reference fixture with independent Python and the Rust native verifier. `tests/r2_reference.py` is an independent public-artifact reference, not a second secret-bearing dealer/trustee implementation.

## Complete local workflow

The dealer creates a **new** directory; it refuses to overwrite an existing one. Example small 4-trustee, 3-of-4, 32-leaf profile (256-bit hashes). All keys made by this example are for testing only.

```sh
BIN=target/release/schbs-r2
$BIN dealer /tmp/r2-new 4 3 3 1 5 4 4 2
# Copy the returned trusted manifest pin from this trusted dealer output.
# Do not obtain the pin from an untrusted repository.
PIN='replace_with_trusted_64_hex_digest'
python3 scripts/r2_evaluate.py "$BIN" /tmp/r2-new "$PIN" /tmp/r2-demo \
  --leaf 0 --workers 2 --python
```

For the exact paper reference, use `dealer /tmp/r2-ref 40 30 30 10 10 4 4 4`. The evaluation harness consumes a fresh leaf with separate CLI processes, first quorum 1..t, second quorum N-t+1..N. It requires r<=t (the protocol itself also supports r>t; tested). Do not run twice on the same leaf. The local CLI arguments are documented in `specification/r2.md`.

## Security boundary

- Dealer trusted; public manifest digest must be provisioned authentically out-of-band. Each trustee receives only its own `private/i/` directory, not other seeds. Private dirs and databases must be transferred through confidential authenticated provisioning; keep them on a trusted non-cloned filesystem. Publish the separate `public/` directory. Do not copy/restore private trustee directories to recover old authorization state.
- CLI `--approve` is an explicit trusted **local** operator action. It is not a remote client's authorization flag. In production integrate independent local approval/authentication policy, secure transport, rollback-resistant storage, and a reviewed service wrapper. No network server or TLS provisioning is implemented here.
- SQLite strict monotone counters, `synchronous=EXTRA`, rollback journal, exclusive OS file lock, commit before protected derivation. Process death before and after commit tested; no hardware power-loss or malicious snapshot rollback proof. Missing state is an error, not permission to reinitialize.
- Gate, receipt and opening checks are enforced at the protocol boundary. Public correction blocks are authenticated before use; each trustee independently checks its gate. An immutable verified-context object can be cached only within the public combiner. Final native verification mandatory.
- Best-effort cleansing; no audited constant-time/side-channel claim. Toolchain checksum recorded, official authenticity comparison still outstanding. Pinned public repository digests instantiate the mathematical authenticated-setup assumption and introduce a concrete storage-integrity assumption; not a new QROM security theorem.

## Contents

`crates/schbs-r2`: complete dealer, streaming per-leaf repository, receipt and certificate processing, multiproofs, SQLite state, two-phase trustee calls, direct/cached public combination and CLI. `specification/r2.md` specifies exact wire framing and limits. `tests/r2_reference.py` independently verifies the public transcript, field interpolation, and native signature. `validation/r2/` contains actual setup and three online trial logs, environment and test results. `test-vectors/r2-h10/` contains only released public research artifacts for one reference leaf, not the complete setup and no master seed/private state. The original foundation files and test fixtures are retained.

## Observed reference run

N=40,t=r=30,f=10,H10,W4,Wrec4,L=1024, 4 CPU workers. Setup: 68.49 s wall, peak RSS 10,764 KiB (one run, GNU time; not entire OS cache). Public files: 367,558,828 bytes (350.53 MiB), including native data and manifest. Three local process-separated signing trials: 398.78, 387.01, 447.94 ms across sign1, prepare, sign2, combine; independent verification additional. Signature 2508 bytes. No network transport or physical hardware tests. These are exploratory actual timings, not cross-scheme performance comparisons or general deployment latency claims. Data in `validation/r2/`.
