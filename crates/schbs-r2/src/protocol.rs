//! R2 roles. All receipts and openings are untrusted until checked.
use crate::{
    Parameters, h, message,
    repository::{DataBlock, GateBlock, Provision, Repository},
    state,
    wire::*,
};
use schbs_core::{
    Hash, Result,
    domains::{Domain, Namespace},
    field::{F256, Field, dot, weights},
    hash::{cleanse, equal},
    lms::{self, Ots},
};
use std::collections::{BTreeMap, BTreeSet};
fn rseed(ns: &Namespace, i: u32, q: u32, seed: &Hash) -> Hash {
    h(ns, Domain::RSeedRandom, &[i, q], seed)
}
fn cseed(ns: &Namespace, i: u32, q: u32, j: u32, l: u32, seed: &Hash) -> Hash {
    h(ns, Domain::RSeedCell, &[i, q, j, l], seed)
}
fn rec_digest(ns: &Namespace, i: u32, q: u32, s: &Hash, m: &[u8]) -> Hash {
    let mut b = Vec::with_capacity(80 + m.len());
    b.extend_from_slice(s);
    b.extend_from_slice(&ns.receipt_statement(i, q, m));
    h(ns, Domain::RecDigest, &[i, q], &b)
}
fn rec_advance(ns: &Namespace, i: u32, q: u32, j: u32, start: u8, end: u8, mut z: Hash) -> Hash {
    for l in start..end {
        z = h(ns, Domain::RecChain, &[i, q, j, l as u32], &z)
    }
    z
}
fn rec_root(ns: &Namespace, i: u32, q: u32, s: &Hash, ends: &[Hash]) -> Hash {
    let mut b = Vec::new();
    hashes(&mut b, ends);
    let v = h(ns, Domain::RecCompress, &[i, q], &b);
    let tag = h(ns, Domain::RecSeed, &[i, q], s);
    let mut b = [0; 64];
    b[..32].copy_from_slice(&v);
    b[32..].copy_from_slice(&tag);
    h(ns, Domain::RecRoot, &[i, q], &b)
}
pub(crate) fn receipt_root(ns: &Namespace, o: Ots, i: u32, q: u32, seed: &Hash) -> Hash {
    let mut s = rseed(ns, i, q, seed);
    let ends: Vec<_> = (0..o.p())
        .map(|j| {
            let z = h(ns, Domain::RecStart, &[i, q, j as u32], seed);
            rec_advance(ns, i, q, j as u32, 0, o.b(), z)
        })
        .collect();
    let root = rec_root(ns, i, q, &s, &ends);
    cleanse(&mut s);
    root
}
#[derive(Clone, Debug)]
pub struct Receipt {
    i: u32,
    seed: Hash,
    cut: Vec<Hash>,
    ots: Ots,
}
impl Receipt {
    pub fn identity(&self) -> u32 {
        self.i
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put(&mut b, self.i);
        put(&mut b, self.ots.code());
        b.extend_from_slice(&self.seed);
        hashes(&mut b, &self.cut);
        b
    }
    fn read(r: &mut Reader<'_>, p: Parameters, q: u32) -> Result<Self> {
        let i = r.u32()?;
        p.check(i, q)?;
        let ots = Ots::from_code(r.u32()?)?;
        if ots != p.receipt {
            return Err("receipt type");
        };
        let seed = r.hash()?;
        let cut = read_hashes(r, ots.p())?;
        Ok(Self { i, seed, cut, ots })
    }
    pub fn parse(b: &[u8], p: Parameters, q: u32) -> Result<Self> {
        let mut r = Reader::new(b);
        let v = Self::read(&mut r, p, q)?;
        r.finish()?;
        Ok(v)
    }
}
fn issue(ns: &Namespace, p: Parameters, i: u32, q: u32, m: &[u8], master: &Hash) -> Receipt {
    let seed = rseed(ns, i, q, master);
    let a = lms::digits(p.receipt, &rec_digest(ns, i, q, &seed, m));
    let cut = a
        .iter()
        .enumerate()
        .map(|(j, &l)| {
            rec_advance(
                ns,
                i,
                q,
                j as u32,
                0,
                l,
                h(ns, Domain::RecStart, &[i, q, j as u32], master),
            )
        })
        .collect();
    Receipt {
        i,
        seed,
        cut,
        ots: p.receipt,
    }
}
fn check_rec(
    repo: &crate::repository::TrusteeView,
    g: &GateBlock,
    q: u32,
    m: &[u8],
    r: &Receipt,
) -> Result<()> {
    message(m)?;
    let p = repo.parameters();
    p.check(r.i, q)?;
    if r.ots != p.receipt || r.cut.len() != p.receipt.p() {
        return Err("receipt shape");
    };
    let ns = repo.namespace();
    let a = lms::digits(r.ots, &rec_digest(ns, r.i, q, &r.seed, m));
    let ends: Vec<_> = a
        .iter()
        .enumerate()
        .map(|(j, &l)| rec_advance(ns, r.i, q, j as u32, l, r.ots.b(), r.cut[j]))
        .collect();
    if !equal(
        &rec_root(ns, r.i, q, &r.seed, &ends),
        &g.receipt[(r.i - 1) as usize],
    ) {
        return Err("receipt authentication");
    };
    Ok(())
}
pub fn check_receipt(repo: &Repository, q: u32, m: &[u8], r: &Receipt) -> Result<()> {
    check_rec(repo, &repo.gate(q)?, q, m, r)
}
fn random_eval(repo: &Repository, d: &DataBlock, q: u32, r: &Receipt) -> F256 {
    F256::from_bytes(h(repo.namespace(), Domain::RRawRandom, &[r.i, q], &r.seed))
        .add(F256::from_bytes(d.correction(repo.parameters(), r.i, None)))
}
fn lambda(ids: impl Iterator<Item = u32>) -> Result<Vec<F256>> {
    let xs: Vec<_> = ids.map(|i| F256::from_u64(i as u64)).collect();
    weights(&xs, F256::ZERO)
}
#[derive(Clone, Debug)]
pub struct Context {
    q: u32,
    m: Vec<u8>,
    r: Hash,
    cert: Vec<Receipt>,
}
impl Context {
    pub fn leaf(&self) -> u32 {
        self.q
    }
    pub fn message(&self) -> &[u8] {
        &self.m
    }
    pub fn randomizer(&self) -> Hash {
        self.r
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(b"SCHR2C01");
        put(&mut b, self.q);
        put(&mut b, self.m.len() as u32);
        b.extend_from_slice(&self.m);
        b.extend_from_slice(&self.r);
        put(&mut b, self.cert.len() as u32);
        for x in &self.cert {
            b.extend_from_slice(&x.encode())
        }
        b
    }
    pub fn parse(b: &[u8], p: Parameters) -> Result<Self> {
        let mut r = Reader::new(b);
        if r.take(8)? != b"SCHR2C01" {
            return Err("context version");
        };
        let q = r.u32()?;
        p.check(1, q)?;
        let n = r.u32()? as usize;
        if n > crate::MAX_MESSAGE {
            return Err("message limit");
        };
        let m = r.take(n)?.to_vec();
        let random = r.hash()?;
        if r.u32()? != p.t as u32 {
            return Err("certificate count");
        };
        let cert: Vec<_> = (0..p.t)
            .map(|_| Receipt::read(&mut r, p, q))
            .collect::<Result<_>>()?;
        if cert.windows(2).any(|w| w[0].i >= w[1].i) {
            return Err("certificate order or duplicate");
        };
        r.finish()?;
        Ok(Self {
            q,
            m,
            r: random,
            cert,
        })
    }
}
/// Exact same-message certificate check. Can only be constructed by this module.
pub struct VerifiedContext {
    pin: Hash,
    ctx: Context,
    digits: Vec<u8>,
    gate: GateBlock,
}
impl VerifiedContext {
    pub fn verify(repo: &crate::repository::TrusteeView, ctx: &Context) -> Result<Self> {
        let p = repo.parameters();
        p.check(1, ctx.q)?;
        message(&ctx.m)?;
        if ctx.cert.len() != p.t as usize || ctx.cert.windows(2).any(|w| w[0].i >= w[1].i) {
            return Err("certificate count/order");
        };
        let gate = repo.gate(ctx.q)?;
        if !equal(
            &h(repo.namespace(), Domain::RCommit, &[ctx.q], &ctx.r),
            &gate.commit,
        ) {
            return Err("randomizer commitment");
        };
        for rec in &ctx.cert {
            check_rec(repo, &gate, ctx.q, &ctx.m, rec)?
        }
        let digits = lms::digits(
            p.native.ots(),
            &lms::digest(&repo.public_key().id, ctx.q, &ctx.r, &ctx.m),
        );
        Ok(Self {
            pin: repo.pin(),
            ctx: ctx.clone(),
            digits,
            gate,
        })
    }
    pub fn context(&self) -> &Context {
        &self.ctx
    }
}
fn reconstruct(
    repo: &Repository,
    q: u32,
    shares: &BTreeMap<u32, &Receipt>,
    gate: &GateBlock,
) -> Result<Hash> {
    let p = repo.parameters();
    if shares.len() < p.r as usize {
        return Err("insufficient randomizer shares");
    };
    let data = repo.data(q)?;
    let rs: Vec<_> = shares.values().take(p.r as usize).copied().collect();
    let w = lambda(rs.iter().map(|r| r.i))?;
    let v: Vec<_> = rs.iter().map(|r| random_eval(repo, &data, q, r)).collect();
    let r = dot(&w, &v)?.to_bytes();
    if !equal(
        &h(repo.namespace(), Domain::RCommit, &[q], &r),
        &gate.commit,
    ) {
        return Err("randomizer commitment");
    };
    Ok(r)
}
/// Verify mixed first-round receipts, deduplicate shares and select exactly t same-message receipts.
pub fn prepare_verified(
    repo: &Repository,
    q: u32,
    m: &[u8],
    records: &[(&[u8], &Receipt)],
) -> Result<VerifiedContext> {
    message(m)?;
    let p = repo.parameters();
    p.check(1, q)?;
    if records.len() > 2 * p.n as usize {
        return Err("receipt batch limit");
    };
    let gate = repo.gate(q)?;
    let mut shares = BTreeMap::new();
    let mut cert = BTreeMap::new();
    for &(msg, rec) in records {
        if check_rec(repo, &gate, q, msg, rec).is_ok() {
            shares.entry(rec.i).or_insert(rec);
            if msg == m {
                cert.entry(rec.i).or_insert(rec);
            }
        }
    }
    if cert.len() < p.t as usize {
        return Err("insufficient valid receipts");
    };
    let r = reconstruct(repo, q, &shares, &gate)?;
    let ctx = Context {
        q,
        m: m.to_vec(),
        r,
        cert: cert
            .values()
            .take(p.t as usize)
            .map(|r| (*r).clone())
            .collect(),
    };
    let digits = lms::digits(
        p.native.ots(),
        &lms::digest(&repo.public_key().id, q, &r, m),
    );
    Ok(VerifiedContext {
        pin: repo.pin(),
        ctx,
        digits,
        gate,
    })
}
/// Compatibility wrapper: returns the same serialized context as before.
pub fn prepare(
    repo: &Repository,
    q: u32,
    m: &[u8],
    records: &[(&[u8], &Receipt)],
) -> Result<Context> {
    Ok(prepare_verified(repo, q, m, records)?.ctx)
}
/// Recover randomizer from valid receipts even when messages disagree; no certificate is implied.
pub fn recover_randomizer(
    repo: &Repository,
    q: u32,
    records: &[(&[u8], &Receipt)],
) -> Result<Hash> {
    let p = repo.parameters();
    p.check(1, q)?;
    if records.len() > 2 * p.n as usize {
        return Err("receipt batch limit");
    };
    let gate = repo.gate(q)?;
    let mut shares = BTreeMap::new();
    for &(m, r) in records {
        if check_rec(repo, &gate, q, m, r).is_ok() {
            shares.entry(r.i).or_insert(r);
        }
    }
    reconstruct(repo, q, &shares, &gate)
}
fn node(ns: &Namespace, i: u32, q: u32, k: usize, l: &Hash, r: &Hash) -> Hash {
    let mut b = [0; 64];
    b[..32].copy_from_slice(l);
    b[32..].copy_from_slice(r);
    h(ns, Domain::RNode, &[i, q, k as u32], &b)
}
/// Dealer can reuse tags generated from the same raw-expansion seeds.
pub(crate) fn root_from_tags(ns: &Namespace, i: u32, q: u32, tags: &[Hash]) -> Hash {
    let size = tags.len().next_power_of_two();
    let mut tree = vec![[0; 32]; 2 * size];
    tree[size..size + tags.len()].copy_from_slice(tags);
    for k in (1..size).rev() {
        tree[k] = node(ns, i, q, k, &tree[2 * k], &tree[2 * k + 1]);
    }
    tree[1]
}
pub(crate) fn tag_tree(ns: &Namespace, p: Parameters, i: u32, q: u32, master: &Hash) -> Vec<Hash> {
    let size = p.cells().next_power_of_two();
    let mut tree = vec![[0; 32]; 2 * size];
    let b = p.native.ots().b() as usize;
    for a in 0..p.cells() {
        let (j, l) = ((a / b) as u32, (a % b) as u32);
        let mut s = cseed(ns, i, q, j, l, master);
        tree[size + a] = h(ns, Domain::RTag, &[i, q, j, l], &s);
        cleanse(&mut s)
    }
    for k in (1..size).rev() {
        tree[k] = node(ns, i, q, k, &tree[2 * k], &tree[2 * k + 1])
    }
    tree
}
fn positions(p: Parameters, digits: &[u8]) -> Vec<usize> {
    let b = p.native.ots().b() as usize;
    digits
        .iter()
        .enumerate()
        .filter(|&(_, l)| (*l as usize) < b)
        .map(|(j, &l)| j * b + l as usize)
        .collect()
}
/// Canonical proof order: levels bottom-up, selected frontier in increasing heap index.
fn proof_indices(size: usize, pos: &[usize]) -> Vec<usize> {
    let mut level: BTreeSet<_> = pos.iter().map(|x| size + x).collect();
    let mut proof = Vec::new();
    while !level.is_empty() && !level.contains(&1) {
        for &k in &level {
            if !level.contains(&(k ^ 1)) {
                proof.push(k ^ 1)
            }
        }
        level = level.iter().map(|x| x / 2).collect()
    }
    proof
}
#[derive(Clone, Debug)]
pub struct Opening {
    i: u32,
    seeds: Vec<Hash>,
    proof: Vec<Hash>,
}
impl Opening {
    pub fn identity(&self) -> u32 {
        self.i
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put(&mut b, self.i);
        put(&mut b, self.seeds.len() as u32);
        hashes(&mut b, &self.seeds);
        put(&mut b, self.proof.len() as u32);
        hashes(&mut b, &self.proof);
        b
    }
    pub fn parse(bytes: &[u8], p: Parameters, q: u32) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let i = r.u32()?;
        p.check(i, q)?;
        let s = r.u32()? as usize;
        if s > p.native.ots().p() {
            return Err("seed count");
        };
        let seeds = read_hashes(&mut r, s)?;
        let k = r.u32()? as usize;
        if k > s * (p.cells().next_power_of_two().trailing_zeros() as usize) {
            return Err("proof count");
        };
        let proof = read_hashes(&mut r, k)?;
        r.finish()?;
        Ok(Self { i, seeds, proof })
    }
}
fn check_open(
    repo: &Repository,
    v: &VerifiedContext,
    o: &Opening,
    d: &DataBlock,
) -> Result<Vec<Hash>> {
    let p = repo.parameters();
    p.check(o.i, v.ctx.q)?;
    let pos = positions(p, &v.digits);
    let size = p.cells().next_power_of_two();
    if pos.len() != o.seeds.len() || proof_indices(size, &pos).len() != o.proof.len() {
        return Err("opening proof shape");
    };
    let ns = repo.namespace();
    let b = p.native.ots().b() as usize;
    let mut level = BTreeMap::new();
    for (&a, s) in pos.iter().zip(&o.seeds) {
        level.insert(
            size + a,
            h(
                ns,
                Domain::RTag,
                &[o.i, v.ctx.q, (a / b) as u32, (a % b) as u32],
                s,
            ),
        );
    }
    let mut pr = o.proof.iter();
    while !level.is_empty() && !level.contains_key(&1) {
        let mut parent = BTreeMap::new();
        for (&k, val) in &level {
            if level.contains_key(&(k ^ 1)) && k % 2 == 1 {
                continue;
            };
            let sib = match level.get(&(k ^ 1)) {
                Some(s) => s,
                None => pr.next().ok_or("missing proof")?,
            };
            let (l, r) = if k % 2 == 0 { (val, sib) } else { (sib, val) };
            parent.insert(k / 2, node(ns, o.i, v.ctx.q, k / 2, l, r));
        }
        level = parent;
    }
    if pr.next().is_some()
        || (!pos.is_empty()
            && !equal(
                level.get(&1).ok_or("no root")?,
                &v.gate.tags[(o.i - 1) as usize],
            ))
    {
        return Err("opening authentication");
    };
    let mut out = d.ends.clone();
    for (&a, s) in pos.iter().zip(&o.seeds) {
        out[a / b] = F256::from_bytes(h(
            ns,
            Domain::RRawCell,
            &[o.i, v.ctx.q, (a / b) as u32, (a % b) as u32],
            s,
        ))
        .add(F256::from_bytes(d.correction(p, o.i, Some(a))))
        .to_bytes();
    }
    Ok(out)
}
pub fn check_decode(repo: &Repository, ctx: &Context, o: &Opening) -> Result<Vec<Hash>> {
    let v = VerifiedContext::verify(repo, ctx)?;
    let d = repo.data(ctx.q)?;
    check_open(repo, &v, o, &d)
}
/// Direct and cached paths use identical authenticated decoding. Neither trusts a claimed verified flag.
pub fn combine(repo: &Repository, ctx: &Context, openings: &[Opening]) -> Result<Vec<u8>> {
    let v = VerifiedContext::verify(repo, ctx)?;
    combine_verified(repo, &v, openings)
}
pub fn combine_verified(
    repo: &Repository,
    v: &VerifiedContext,
    openings: &[Opening],
) -> Result<Vec<u8>> {
    combine_inner(repo, v, openings, false)
}
pub fn combine_direct(repo: &Repository, ctx: &Context, openings: &[Opening]) -> Result<Vec<u8>> {
    let v = VerifiedContext::verify(repo, ctx)?;
    combine_inner(repo, &v, openings, true)
}
fn combine_inner(
    repo: &Repository,
    v: &VerifiedContext,
    openings: &[Opening],
    direct: bool,
) -> Result<Vec<u8>> {
    if !equal(&repo.pin(), &v.pin) {
        return Err("context setup mismatch");
    };
    let p = repo.parameters();
    if openings.len() > 2 * p.n as usize {
        return Err("opening batch limit");
    };
    let data = repo.data(v.ctx.q)?;
    let mut valid = BTreeMap::new();
    for (index, o) in openings.iter().enumerate() {
        let result = if direct && index != 0 {
            let vv = VerifiedContext::verify(repo, &v.ctx)?;
            check_open(repo, &vv, o, &data)
        } else {
            check_open(repo, v, o, &data)
        };
        if let Ok(z) = result {
            valid.entry(o.i).or_insert(z);
        }
    }
    if valid.len() < p.t as usize {
        return Err("insufficient authenticated openings");
    };
    let set: Vec<_> = valid.iter().take(p.t as usize).collect();
    let w = lambda(set.iter().map(|&(&i, _)| i))?;
    let mut cut = data.ends.clone();
    for (j, &l) in v.digits.iter().enumerate() {
        if l < p.native.ots().b() {
            let values: Vec<_> = set.iter().map(|(_, z)| F256::from_bytes(z[j])).collect();
            cut[j] = dot(&w, &values)?.to_bytes();
        }
    }
    let s = lms::serialize_signature(p.native, v.ctx.q, &v.ctx.r, &cut, &repo.path(v.ctx.q)?)?;
    if !lms::verify(repo.public_key(), &v.ctx.m, &s) {
        return Err("native verification failed");
    };
    Ok(s)
}
/// Trustee calls require a trusted local approval decision. No caller-supplied gate flag.
/// Each operation commits its monotone counter before deriving a protected response.
pub struct Trustee<'a> {
    repo: &'a crate::repository::TrusteeView,
    provision: Provision,
}
impl<'a> Trustee<'a> {
    pub fn new(repo: &'a crate::repository::TrusteeView, provision: Provision) -> Result<Self> {
        repo.parameters().check(provision.i, 0)?;
        if !equal(&repo.pin(), &provision.pin) {
            return Err("provision setup mismatch");
        };
        Ok(Self { repo, provision })
    }
    pub fn sign1(&self, q: u32, m: &[u8], approved: bool) -> Result<Receipt> {
        let p = self.repo.parameters();
        let i = self.provision.i;
        p.check(i, q)?;
        message(m)?;
        if !approved {
            return Err("first approval");
        };
        let _guard = state::consume(&self.provision.state, &self.provision.pin, i, q, false)?;
        Ok(issue(
            self.repo.namespace(),
            p,
            i,
            q,
            m,
            &self.provision.seed,
        ))
    }
    pub fn sign2(&self, ctx: &Context, approved: bool) -> Result<Opening> {
        let p = self.repo.parameters();
        let i = self.provision.i;
        p.check(i, ctx.q)?;
        if !approved {
            return Err("second approval");
        };
        let v = VerifiedContext::verify(self.repo, ctx)?;
        let _guard = state::consume(&self.provision.state, &self.provision.pin, i, ctx.q, true)?;
        let ns = self.repo.namespace();
        let q = ctx.q;
        let pos = positions(p, &v.digits);
        let b = p.native.ots().b() as usize;
        let seeds = pos
            .iter()
            .map(|&a| {
                cseed(
                    ns,
                    i,
                    q,
                    (a / b) as u32,
                    (a % b) as u32,
                    &self.provision.seed,
                )
            })
            .collect();
        let size = p.cells().next_power_of_two();
        let tree = tag_tree(ns, p, i, q, &self.provision.seed);
        let proof = proof_indices(size, &pos).iter().map(|&k| tree[k]).collect();
        Ok(Opening { i, seeds, proof })
    }
}
