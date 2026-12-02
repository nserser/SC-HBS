# SC-HBS foundation byte specification v1

Reference: v0.35, Sections 3, 5 and 6; Appendices A, C, D, F and H. This document fixes choices left open by the mathematical manuscript. It specifies the implemented foundational interfaces and the intended obligations of the not-yet-built protocol layer. It is not a claim that the full wire protocol is implemented.

## 1. Concrete profile and indices

All native hash, threshold hash/tag, master seed, opening seed, randomizer and cell values are 32 bytes. `n=kappa=lambda_H=256`. Native identifier I is 16 bytes; sid is a fixed independently assigned 32-byte setup identifier, chosen before derivations. The supported reference native profile is SHA256/M32/H10 with LMOTS SHA256/N32/W4 (typecodes 6 and 3), p=67, B=15, L=1024, signature length 2508, public key length 56. H5 is used for 32-leaf interoperability tests, not a reduced digest-security profile. Other RFC 8554 SHA256/N32/M32 W1, W2, W8 and heights 15,20,25 are representable. H5/H10 are the actually tested heights. Receipt width is to be explicitly authenticated by R2 setup; reference W4. No HSS or XMSS implementation is claimed.

Trustee i=1..N; q=0..L-1; chain j=0..p-1; chain position ell=0..B; code position k=0..489; base bit b=0..p*w-1; vector coordinate c=0..28; e=0 or 1. Cells exclude terminal ell=B. This is a fixed zero-based translation for bit/code/vector indices from the paper's one-based notation. Systematic sets are the first t-1 (or r-1) trustees, evaluation points integer field elements alpha_i=i. Reference committee N=40,t=30,r=30,f=10; coded uses r=0 as an unused field. `Config::validate` requires 2<=t<=N, f<t, 2t>N+f, t<=N-f; coded additionally f<=t-2 and N<512; R2 requires r>f, r<=N-f, r+t>N+f. Numeric availability is deliberately required by the implementation profile, not by every theorem. R2 r>1 is required for the local one-trustee unpredictability/round optimality interpretation. No general liveness guarantee follows. For R2 all u16 nonzero committee indices inject into the field.

## 2. Native LMS

All RFC inputs unchanged; `u_b(x)` is b-byte big-endian unsigned integer. D_PBLC=0x8080, D_MESG=0x8181, D_LEAF=0x8282, D_INTR=0x8383. Chain step H(I||u4(q)||u2(j)||u1(ell)||z); message digest H(I||u4(q)||u2(D_MESG)||R||M); public compression H(I||u4(q)||u2(D_PBLC)||ordered endpoints). Heap leaves numbered L+q. Leaf H(I||u4(node)||u2(D_LEAF)||compressed endpoint key). Internal H(I||u4(node)||u2(D_INTR)||left||right). All hashes SHA-256. Digit and checksum rules exactly RFC 8554 Appendix B. For widths 1,2,4,8: (p,B,ls)=(265,1,7),(133,3,6),(67,15,4),(34,255,0). Digit bit order MSB first. beta(d) concatenates the p native digits as fixed-width w-bit strings; first 256 bits equal d.

Public key = u4(LMS type)||u4(LMOTS type)||I||root. Native signature = u4(q)||u4(LMOTS type)||R||p cut values in chain order||u4(LMS type)||h authentication nodes bottom-to-top. All lengths checked exactly; no trailing bytes, unknown typecode or out-of-range q. Final verification computes candidate endpoints and root from any supplied signature bytes, not just signatures generated internally. `serialize_signature` is a formatting primitive, not a signing authorization. Native setup uses independent OS CSPRNG chain starts in the dealer workspace. The RFC Appendix A seeded starts are used *only* for the public RFC test fixture, and are not the deployed SC-HBS generation method. Coded native R=0; R2 native R independently sampled at dealer setup (full R2 dealer not yet implemented).

## 3. Field encodings and arithmetic

### GF(2^9)
Polynomial basis modulo x^9+x^4+1 (0x211 including degree-nine term). Field element integer bits j are polynomial coefficients x^j. Primitive element x (integer 2), order 511. Field addition XOR. Canonical field value 0..511. Wire packed sequences: nine bits per element, highest bit first; unused low bits of last byte zero. Decoder rejects incorrect length and nonzero padding. Embed a 32-byte cell as its 256 MSB-first bits followed by five zero bits; split into 29 groups of nine. Decode only if length=29 and trailing five bits zero. The public corrections may be unpacked to aligned u16 arrays for arithmetic; this does not change the stored representation or field.

### GF(2^256)
Polynomial basis modulo x^256+x^10+x^5+x^2+1 (low reduction mask 0x425). Canonical 32-byte big-endian polynomial integer. Internally four little-endian 64-bit limbs. XOR addition; fixed-iteration shift/XOR portable multiplication; optional x86 carry-less product followed by two sparse reduction folds. Runtime feature detection gates all PCLMULQDQ calls. Independent Python Rabin irreducibility test verifies both moduli; not merely selected heuristically. Inversions are used for public nonzero interpolation denominators; API rejects zero. No side-channel claim for arbitrary inversion of secret inputs. Lagrange weights for public points use one batch inverse, then weighted field dot products. Duplicate points and empty collections rejected.

## 4. BCH and directions

Primitive binary BCH length 511 with roots x^i, i=1..56 in GF(512). Product over doubling closure of these roots gives 234-degree binary generator g. Full code dimension 277. Use systematic encoding `c(X)=X^234 a(X)+rem(X^234 a(X),g(X))`, information coefficients a_256..a_276 set to zero; delete these 21 zero high positions. Digest bit i in MSB-first byte order is a_i for i=0..255. Output bit k is coefficient c_k, k=0..489. The resulting 256-by-490 generator has an identity information submatrix at columns 234..489. Each of the 490 columns is nonzero (checked). Designed distance >=57 by the BCH root argument in Appendix C, not by sampling minimum weight. Rust caches rows and column supports. Directions g_k=(1,omega_k,...,omega_k^28) with omega_k=k, all distinct. Zero omega is allowed, and omega^0=1. The root count, dimension, polynomial irreducibility, primitive-element order, nonzero columns and systematic embedding are reproducibly validated. The Python check uses polynomial long division; it does not call Rust arithmetic. The free-XOR identity was tested for all code positions.

## 5. Threshold-layer addressed hashing

For one authenticated LMS instance, `P=I` with the high bit of its first byte flipped. P differs from I, hence no threshold input can equal any native input of the same instance. Do not reuse sid or seed across instances/profiles. Multi-instance namespace management is not covered by this single-instance encoding. Threshold SHA-256 input is

`P[16] || ASCII("SCHBS")[5] || u1(1) || u1(profile) || u1(domain) || sid[32] || u4(index_0) || ... || u4(index_{a-1}) || numerical_input`

Profile=1 coded, 2 R2. Domain arity is fixed by the following table; numerical input is interpreted as the complete remaining bytes. All hashes output 32 bytes, except coded raw field hashes truncated to the *first* nine output bits, and coded offset uses full output with final bit forced to 1 (uniform in odd strings in ROM). Different labels/seed roles have distinct domain codes, even when numerical input agrees. Each coded data coordinate has its own address. No multiple raw field coordinates per one hash, no XOF, no altered native hash inputs.

| Domain (decimal) | Ordered indices | Numerical input |
|---|---|---|
| 1 CBase | i,q,b | master seed (32) |
| 2 COffset | i,q | master seed (32) |
| 3 CMask | i,q,j,k,e | selected code label (32) |
| 4 CData | i,q,j,ell,c | w ordered base labels (32w) |
| 5 CTag | i,q,b,e | base label (32) |
| 6 CRoot | i,q | 2pw tags, ordered (b,e), e=0 then 1 |
| 16 RSeedRandom | i,q | master seed (32) |
| 17 RSeedCell | i,q,j,ell | master seed (32) |
| 18 RRawRandom | i,q | randomizer opening seed (32) |
| 19 RRawCell | i,q,j,ell | cell opening seed (32) |
| 20 RTag | i,q,j,ell | cell opening seed (32) |
| 21 RNode | i,q,node | left||right (64) |
| 22 RCommit | q | prescribed randomizer (32) |
| 23 RecStart | i,q,j | master seed (32) |
| 24 RecChain | i,q,j,ell | receipt chain value (32) |
| 25 RecDigest | i,q | receipt randomizer (32)||statement |
| 26 RecCompress | i,q | p_rec endpoints (32p_rec) |
| 27 RecSeed | i,q | randomizer opening seed (32) |
| 28 RecRoot | i,q | V_iq||H_RecSeed(s_iq) (64) |

Receipt statement = sid[32]||u4(i)||u4(q)||u8(len(M))||M. The randomizer opening seed is *the same numerical value* as the receipt randomizer, not two independent derivations. The complete configured parameter set must be fixed in the authenticated manifest; the low-level Namespace API checks domain family, arity and broad lengths only. Callers must enforce index ranges and exact lengths for their configured width, and reject malformed contexts. Shape checks alone are not authorization. For the forthcoming R2 tag tree, leaves in (chain,ell) order, pad with zero 32-byte tags to next power of two, internal heap nodes 1..next_power_of_two-1, and verify canonical multiproofs using cut-derived positions; the proof parser and gate are not yet implemented. Padding choice is deterministic and independent of secrets.

## 6. Systematic sharing and fused reconstruction

For scalar sharing threshold k use points (0,alpha_1,...,alpha_{k-1}) with values (z,u_1,...,u_{k-1}); public correction at i>=k = interpolation at alpha_i XOR raw_i. Omitted corrections are zero. The same interpolation primitive applies to the coded mask difference (systematic nonzero points only) and coded vector shares coordinatewise. `sharing::systematic` is this low-level primitive; not a full dealer. `Rows` contains corrected selected scalar masks and data vector; caller must authenticate before invocation and choose t distinct genuine trustees with common context. Direct computes y_i=D_i+alpha_i*sum_k(g_k*V_ik), then interpolate at zero. Fused computes A=sum_i(lambda_i*D_i), B_k=sum_i(lambda_i*alpha_i*V_ik) and A+sum_k(g_k*B_k). Equality follows by distributing linear maps over the field. This is not a changed sharing distribution, nor a shortcut around individual checks. Preserve `CheckDecode`, use checked final padding and unchanged native verification in the eventual combiner. Measured isolated microkernel times are not end-to-end speedups.

## 7. Authorization, public data, and release boundary

`state` contains pure transition functions. Coded accepts approved q within capacity if first use, q>last, or q=last and exact digest equal; conflicting digest or older leaf rejected. R2 counters independent and strictly increasing; second phase requires actual gate verification and local approval, not round-one participation. Test state accepts booleans supplied by caller; do not expose this interface to untrusted clients. In a complete service, hold serialized transaction across policy/gate decision and commit, then derive/release protected response only after durable commit. On crash after commit consume leaf; never roll back. Durable transactions are required in prototype; ordinary SQLite alone cannot resist malicious snapshot restoration or cloning. Hardware rollback protection is a later deployment gate. Neither state persistence nor actual receipt gate is implemented in this foundation.

The future authenticated repository binds fixed version, profile, I, sid, n,kappa,hash width, native and receipt typecodes, N,t,r,f,L, code definition, field polynomials, evaluation points/systematic sets, roots, all corrections and native public data. Use bounded indexed immutable leaf chunks with authenticated lengths and block digests; authenticate manifest through trusted provisioning, not a self-reported digest. Proposed repo and certificate wire framing must be completed/tested in R2 milestone before accepting untrusted bytes. Dealer private database, master seeds and unused chain starts must not be written into public output, logs, or crash dumps. Best-effort cleanse is not complete erasure. Compiler spills, libcrypto internals, OS side channels, physical leakage and rollback remain separate security engineering obligations.

## 8. Validation, sources and assurance

- Paper v0.35 source: `sections/03-preliminaries.tex`, `sections/05-coded-construction.tex`, `sections/06-randomized-construction.tex`, `appendices/C-coded-algebra.tex`, `appendices/H-analytical-resources.tex`.
- RFC 8554 (https://www.rfc-editor.org/rfc/rfc8554.html), sections 4–5 and appendices A,B,F. Appendix F Test Case 2 top-level public key regenerated using published I/SEED; all bytes match. H5 independently generated signatures checked both directions for every width. No external Cisco/third-party signer run and no full published HSS signature vector verification claim.
- OpenSSL EVP guidance: https://docs.openssl.org/3.5/man7/ossl-guide-migration/ . Supported digest APIs selected, not custom SHA. System library dependency must be reviewed/pinned for final release.
- Logs in `validation/`, public fixtures in `test-vectors/`. Tests validate arithmetic, concrete parameters and interface decisions, not adaptive QROM proofs in executable code. No formal constant-time audit, fuzzing campaign or durable-state crash injection yet. Release only after complete protocol, persistence, authenticated storage, fuzzing, fault testing and external review.
