//! Independent research reproductions, not author artifacts or production signers.
//! Online roles are distinct types. No network, private provisioning serialization or rollback defense.
use schbs_core::{
    Hash, Result,
    field::{F256, Field, weights},
    hash::{OsRandom, cleanse, equal, sha256},
    lms::{self, DealerLeaf, Identifier, Lms, Tree},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Instant,
};

pub const ZERO: Hash = [0; 32];
pub fn rand(r: &mut OsRandom) -> Result<Hash> {
    let mut x = ZERO;
    r.fill(&mut x).map_err(|_| "entropy")?;
    Ok(x)
}
fn xor(a: &mut Hash, b: &Hash) {
    for (x, y) in a.iter_mut().zip(b) {
        *x ^= *y
    }
}
fn prf(k: &Hash, parts: &[&[u8]]) -> Hash {
    // HMAC-SHA256 with a fixed 32-byte key. Each caller has a canonical domain.
    let mut ipad = [0x36; 64];
    let mut opad = [0x5c; 64];
    for i in 0..32 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut all: [&[u8]; 16] = [&[]; 16];
    all[0] = &ipad;
    all[1..parts.len() + 1].copy_from_slice(parts);
    let mut inner = sha256(&all[..parts.len() + 1]);
    let out = sha256(&[&opad, &inner]);
    cleanse(&mut inner);
    cleanse(&mut ipad);
    cleanse(&mut opad);
    out
}
fn all_subsets(n: usize, t: usize) -> Vec<u64> {
    fn rec(n: usize, t: usize, i: usize, s: u64, o: &mut Vec<u64>) {
        if t == 0 {
            o.push(s);
            return;
        }
        for j in i..=n - t {
            rec(n, t - 1, j + 1, s | (1 << j), o)
        }
    }
    let mut o = vec![];
    rec(n, t, 0, 0, &mut o);
    o
}
pub fn choose(n: usize, t: usize) -> u64 {
    if t > n {
        return 0;
    }
    let t = t.min(n - t);
    (0..t).fold(1u64, |a, i| a * (n - i) as u64 / (i + 1) as u64)
}
pub fn quorum_for(c: Config, q: usize) -> u64 {
    let count = choose(c.n, c.t);
    if count > c.cap() as u64 {
        (1 << c.t) - 1
    } else {
        let v = all_subsets(c.n, c.t);
        v[q % v.len()]
    }
}
fn ids(j: u64, n: usize) -> impl Iterator<Item = usize> {
    (0..n).filter(move |&i| j & (1 << i) != 0)
}
#[derive(Copy, Clone, Debug)]
pub struct Config {
    pub n: usize,
    pub t: usize,
    pub f: usize,
    pub native: Lms,
}
impl Config {
    pub fn check(self) -> Result<Self> {
        if self.n < 2
            || self.n > 40
            || self.t < 2
            || self.t > self.n
            || self.f >= self.t
            || self.t > self.n - self.f
            || 2 * self.t <= self.n + self.f
            || ![5, 10].contains(&self.native.h())
        {
            return Err("unsupported/high-threshold parameters");
        }
        Ok(self)
    }
    pub fn cap(self) -> usize {
        self.native.leaves() as usize
    }
    fn b(self) -> usize {
        self.native.ots().b() as usize
    }
    fn p(self) -> usize {
        self.native.ots().p()
    }
    fn cells(self) -> usize {
        self.p() * self.b()
    }
    fn quorum(self, j: u64) -> Result<()> {
        if j >> self.n != 0 || j.count_ones() as usize != self.t {
            Err("quorum")
        } else {
            Ok(())
        }
    }
    fn request(self, q: usize, m: &[u8]) -> Result<()> {
        if q >= self.cap() || m.len() > 1 << 20 {
            Err("request bounds")
        } else {
            Ok(())
        }
    }
}
/// Local benchmark state only, trusted filesystem. Claim is never rolled back, even on failure.
/// Each role is provisioned in a fresh private directory. No API for recreating a missing state.
struct State {
    dir: PathBuf,
}
impl State {
    fn new(root: &Path, i: usize) -> Result<Self> {
        let dir = root.join(format!("trustee-{i}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|_| "state directory")?;
        File::open(root)
            .and_then(|f| f.sync_all())
            .map_err(|_| "state sync")?;
        Ok(Self { dir })
    }
    fn claim(&self, q: usize, phase: u8, data: &[u8]) -> Result<()> {
        let p = self.dir.join(format!("{q}.{phase}"));
        let temp = self.dir.join(format!("{q}.{phase}.pending"));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|_| "already consumed or state missing")?;
        f.write_all(data)
            .and_then(|_| f.sync_all())
            .and_then(|_| fs::hard_link(&temp, &p))
            .and_then(|_| File::open(&self.dir)?.sync_all())
            .map_err(|_| "state commit")?;
        Ok(())
    }
    fn pending(&self, q: usize) -> Result<Vec<u8>> {
        let f = File::open(self.dir.join(format!("{q}.1"))).map_err(|_| "no first phase")?;
        let mut m = vec![];
        f.take((1 << 20) + 1)
            .read_to_end(&mut m)
            .map_err(|_| "pending message")?;
        if m.len() > 1 << 20 {
            return Err("pending bounds");
        }
        Ok(m)
    }
}
#[derive(Clone, Debug)]
pub struct Share {
    pub i: usize,
    pub q: usize,
    pub j: u64,
    pub words: Vec<Hash>,
}
fn collect<'a>(c: Config, q: usize, j: u64, s: &'a [Share], len: usize) -> Result<Vec<&'a Share>> {
    c.quorum(j)?;
    if s.len() != c.t {
        return Err("share count");
    }
    let mut out = vec![];
    for i in ids(j, c.n) {
        let x = s.iter().find(|x| x.i == i).ok_or("missing identity")?;
        if x.q != q || x.j != j || x.words.len() != len {
            return Err("share dimensions");
        }
        out.push(x)
    }
    Ok(out)
}
fn sign_out(
    key: &lms::PublicKey,
    q: usize,
    r: &Hash,
    m: &[u8],
    cut: &[Hash],
    path: &[Hash],
) -> Result<Vec<u8>> {
    let s = lms::serialize_signature(key.profile, q as u32, r, cut, path)?;
    if !lms::verify(key, m, &s) {
        return Err("native verification");
    }
    Ok(s)
}
fn ds(c: Config, id: &Identifier, q: usize, r: &Hash, m: &[u8]) -> Vec<u8> {
    lms::digits(c.native.ots(), &lms::digest(id, q as u32, r, m))
}
fn tree_from(c: Config, id: Identifier, ends: &[Vec<Hash>]) -> Result<Tree> {
    let keys = ends
        .iter()
        .enumerate()
        .map(|(q, e)| lms::compress(&id, q as u32, c.native.ots(), e))
        .collect::<Result<Vec<_>>>()?;
    Tree::from_keys(id, c.native, &keys)
}
fn random_id(r: &mut OsRandom) -> Result<Identifier> {
    let mut x = [0; 16];
    r.fill(&mut x).map_err(|_| "entropy")?;
    Ok(x)
}
fn states(c: Config, root: &Path) -> Result<Vec<State>> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root)
        .map_err(|_| "fresh root required")?;
    (0..c.n).map(|i| State::new(root, i)).collect()
}

// Haystack, KLL25 Algorithms 5–11: CRV contains XOR shares of randomizer, vector of checks,
// native path and complete chain array; exactly one assigned coalition per leaf.
fn hp(k: &Hash, id: &Identifier, q: usize, domain: u8, a: usize, b: usize, input: &[u8]) -> Hash {
    prf(
        k,
        &[
            b"KLL25-HMAC-v1",
            id,
            &(q as u32).to_be_bytes(),
            &[domain],
            &(a as u32).to_be_bytes(),
            &(b as u32).to_be_bytes(),
            input,
        ],
    )
}
struct HayLeaf {
    j: u64,
    r: Hash,
    checks: Vec<Hash>,
    path: Vec<Hash>,
    cells: Vec<Hash>,
}
pub struct HayPublic {
    c: Config,
    pub key: lms::PublicKey,
    leaves: Vec<HayLeaf>,
}
pub struct HayTrustee {
    c: Config,
    id: Identifier,
    i: usize,
    key: Hash,
    cl: Vec<u64>,
    state: State,
    current: std::sync::Mutex<Option<usize>>,
}
impl Drop for HayTrustee {
    fn drop(&mut self) {
        cleanse(&mut self.key)
    }
}
impl HayPublic {
    pub fn coalition(&self, q: usize) -> u64 {
        self.leaves[q].j
    }
    pub fn bytes(&self) -> usize {
        self.c.cap() * (32 * (1 + self.c.t + self.c.native.h() + self.c.p() * (self.c.b() + 1)) + 8)
            + 56
    }
    pub fn private_bytes(&self) -> usize {
        32 * self.c.n
    }
    pub fn prepare(&self, q: usize, s: &[Share]) -> Result<(Hash, Vec<Hash>)> {
        let l = self.leaves.get(q).ok_or("leaf")?;
        let v = collect(self.c, q, l.j, s, 1 + self.c.t)?;
        let mut r = l.r;
        let mut chk = l.checks.clone();
        for x in v {
            xor(&mut r, &x.words[0]);
            for (a, b) in chk.iter_mut().zip(&x.words[1..]) {
                xor(a, b)
            }
        }
        Ok((r, chk))
    }
    pub fn combine(&self, q: usize, m: &[u8], r: &Hash, s: &[Share]) -> Result<Vec<u8>> {
        self.c.request(q, m)?;
        let l = &self.leaves[q];
        let v = collect(self.c, q, l.j, s, self.c.p() + self.c.native.h())?;
        let mut cut = ds(self.c, &self.key.id, q, r, m)
            .iter()
            .enumerate()
            .map(|(i, &a)| l.cells[i * (self.c.b() + 1) + a as usize])
            .collect::<Vec<_>>();
        let mut path = l.path.clone();
        for x in v {
            for (a, b) in cut.iter_mut().zip(&x.words) {
                xor(a, b)
            }
            for (a, b) in path.iter_mut().zip(&x.words[self.c.p()..]) {
                xor(a, b)
            }
        }
        sign_out(&self.key, q, r, m, &cut, &path)
    }
}
impl HayTrustee {
    pub fn first(&self, q: usize, m: &[u8], approved: bool) -> Result<Share> {
        self.c.request(q, m)?;
        let j = self.cl[q];
        if !approved || j & (1 << self.i) == 0 {
            return Err("not approved or not assigned");
        }
        let mut cur = self.current.lock().map_err(|_| "state lock")?;
        self.state.claim(q, 1, m)?;
        *cur = Some(q);
        let mut words = vec![hp(&self.key, &self.id, q, 1, 0, 0, &[])];
        for k in 0..self.c.t {
            words.push(hp(&self.key, &self.id, q, 2, k, 0, &[]))
        }
        Ok(Share {
            i: self.i,
            q,
            j,
            words,
        })
    }
    pub fn second(&self, q: usize, r: &Hash, chk: &Hash) -> Result<Share> {
        self.c.request(q, &[])?;
        let j = self.cl[q];
        if j & (1 << self.i) == 0 {
            return Err("not assigned");
        }
        let mut cur = self.current.lock().map_err(|_| "state lock")?;
        if *cur != Some(q) {
            return Err("no current first phase");
        }
        *cur = None;
        let m = self.state.pending(q)?;
        self.state.claim(q, 2, &[])?;
        if !equal(chk, &hp(&self.key, &self.id, q, 0, 0, 0, r)) {
            return Err("randomizer authentication");
        }
        let mut words = ds(self.c, &self.id, q, r, &m)
            .iter()
            .enumerate()
            .map(|(a, &b)| hp(&self.key, &self.id, q, 4, a, b as usize, &[]))
            .collect::<Vec<_>>();
        for k in 0..self.c.native.h() {
            words.push(hp(&self.key, &self.id, q, 3, k, 0, &[]))
        }
        Ok(Share {
            i: self.i,
            q,
            j,
            words,
        })
    }
}
pub fn hay_deal(c: Config, root: &Path, designated: bool) -> Result<(HayPublic, Vec<HayTrustee>)> {
    let c = c.check()?;
    let nc = choose(c.n, c.t);
    if !designated && nc > c.cap() as u64 {
        return Err("insufficient leaves for all coalitions");
    }
    let cl = if designated {
        vec![(1 << c.t) - 1]
    } else {
        all_subsets(c.n, c.t)
    };
    let cl = (0..c.cap()).map(|q| cl[q % cl.len()]).collect::<Vec<_>>();
    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
    let id = random_id(&mut rng)?;
    let mut keys = (0..c.n)
        .map(|_| rand(&mut rng))
        .collect::<Result<Vec<_>>>()?;
    let mut leaves = vec![];
    let mut ends = vec![];
    for (q, &j) in cl.iter().enumerate() {
        let l =
            DealerLeaf::generate(&id, q as u32, c.native.ots(), &mut rng).map_err(|_| "entropy")?;
        ends.push(l.endpoints());
        let mut r = rand(&mut rng)?;
        let mut checks = ids(j, c.n)
            .map(|i| hp(&keys[i], &id, q, 0, 0, 0, &r))
            .collect::<Vec<_>>();
        let mut cells = vec![];
        for a in 0..c.p() {
            for b in 0..=c.b() {
                let mut x = *l.cell(a, b as u8)?;
                for i in ids(j, c.n) {
                    xor(&mut x, &hp(&keys[i], &id, q, 4, a, b, &[]))
                }
                cells.push(x)
            }
        }
        for i in ids(j, c.n) {
            xor(&mut r, &hp(&keys[i], &id, q, 1, 0, 0, &[]));
            for (k, x) in checks.iter_mut().enumerate() {
                xor(x, &hp(&keys[i], &id, q, 2, k, 0, &[]))
            }
        }
        leaves.push(HayLeaf {
            j,
            r,
            checks,
            path: vec![],
            cells,
        })
    }
    let tree = tree_from(c, id, &ends)?;
    for (q, l) in leaves.iter_mut().enumerate() {
        l.path = tree.path(q as u32)?;
        for i in ids(l.j, c.n) {
            for (k, x) in l.path.iter_mut().enumerate() {
                xor(x, &hp(&keys[i], &id, q, 3, k, 0, &[]))
            }
        }
    }
    let trustees = states(c, root)?
        .into_iter()
        .enumerate()
        .map(|(i, state)| HayTrustee {
            c,
            id,
            i,
            key: keys[i],
            cl: cl.clone(),
            state,
            current: std::sync::Mutex::new(None),
        })
        .collect();
    for k in &mut keys {
        cleanse(k)
    }
    Ok((
        HayPublic {
            c,
            key: tree.key,
            leaves,
        },
        trustees,
    ))
}

// ASPEN preview explicit-share interpretation: public endpoints and native tree,
// independent degree t-1 sharing of each nonterminal chain cell, public zero randomizer.
pub struct AspenPublic {
    c: Config,
    pub tree: Tree,
    ends: Vec<Vec<Hash>>,
}
pub struct AspenTrustee {
    c: Config,
    id: Identifier,
    i: usize,
    shares: Vec<Hash>,
    state: State,
}
impl Drop for AspenTrustee {
    fn drop(&mut self) {
        for x in &mut self.shares {
            cleanse(x)
        }
    }
}
impl AspenTrustee {
    pub fn sign(&self, q: usize, m: &[u8], j: u64, approved: bool) -> Result<Share> {
        self.c.request(q, m)?;
        self.c.quorum(j)?;
        if !approved || j & (1 << self.i) == 0 {
            return Err("not approved/member");
        }
        self.state.claim(q, 1, &[])?;
        let words = ds(self.c, &self.id, q, &ZERO, m)
            .iter()
            .enumerate()
            .map(|(a, &b)| {
                if b as usize == self.c.b() {
                    ZERO
                } else {
                    self.shares[q * self.c.cells() + a * self.c.b() + b as usize]
                }
            })
            .collect();
        Ok(Share {
            i: self.i,
            q,
            j,
            words,
        })
    }
}
impl AspenPublic {
    pub fn bytes(&self) -> usize {
        32 * self.c.p() * self.c.cap() + 32 * (2 * self.c.cap() - 1) + 56
    }
    pub fn private_bytes(&self) -> usize {
        32 * self.c.n * self.c.cells() * self.c.cap()
    }
    pub fn combine(&self, q: usize, m: &[u8], j: u64, s: &[Share]) -> Result<Vec<u8>> {
        self.c.request(q, m)?;
        let v = collect(self.c, q, j, s, self.c.p())?;
        let x = ids(j, self.c.n)
            .map(|i| F256::from_u64((i + 1) as u64))
            .collect::<Vec<_>>();
        let w = weights(&x, F256::ZERO)?;
        let mut cut = vec![];
        for (a, b) in ds(self.c, &self.tree.key.id, q, &ZERO, m)
            .into_iter()
            .enumerate()
        {
            if b as usize == self.c.b() {
                cut.push(self.ends[q][a]);
                continue;
            }
            let y = v.iter().zip(&w).fold(F256::ZERO, |z, (s, w)| {
                z.add(w.mul(F256::from_bytes(s.words[a])))
            });
            cut.push(y.to_bytes())
        }
        sign_out(
            &self.tree.key,
            q,
            &ZERO,
            m,
            &cut,
            &self.tree.path(q as u32)?,
        )
    }
}
pub fn aspen_deal(c: Config, root: &Path) -> Result<(AspenPublic, Vec<AspenTrustee>)> {
    let c = c.check()?;
    if c.f * 2 >= c.n {
        return Err("honest majority required");
    };
    let bytes = 32 * c.n * c.cells() * c.cap();
    if bytes > 512 * 1024 * 1024 {
        return Err("prototype memory budget");
    };
    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
    let id = random_id(&mut rng)?;
    let mut trustees = states(c, root)?
        .into_iter()
        .enumerate()
        .map(|(i, state)| AspenTrustee {
            c,
            id,
            i,
            state,
            shares: Vec::with_capacity(c.cells() * c.cap()),
        })
        .collect::<Vec<_>>();
    let mut ends = vec![];
    let xs = (1..=c.n)
        .map(|i| F256::from_u64(i as u64))
        .collect::<Vec<_>>();
    let basis = xs
        .iter()
        .map(|x| {
            let mut p = F256::ONE;
            (0..c.t)
                .map(|_| {
                    let a = p;
                    p = p.mul(*x);
                    a
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    for q in 0..c.cap() {
        let l =
            DealerLeaf::generate(&id, q as u32, c.native.ots(), &mut rng).map_err(|_| "entropy")?;
        ends.push(l.endpoints());
        let mut random = vec![[0u8; 32]; c.t - 1];
        for a in 0..c.p() {
            for b in 0..c.b() {
                rng.fill(random.as_flattened_mut()).map_err(|_| "entropy")?;
                let z = F256::from_bytes(*l.cell(a, b as u8)?);
                for (tr, coef) in trustees.iter_mut().zip(&basis) {
                    let y = random
                        .iter()
                        .zip(&coef[1..])
                        .fold(z, |acc, (r, k)| acc.add(k.mul(F256::from_bytes(*r))));
                    tr.shares.push(y.to_bytes())
                }
            }
        }
        cleanse(random.as_flattened_mut())
    }
    let tree = tree_from(c, id, &ends)?;
    Ok((AspenPublic { c, tree, ends }, trustees))
}

// PRAWNS Sections 3.1, 3.4, 5: independent PRF instance per leaf; directed masks
// use exact message and quorum. Native LMS adaptation (fixed R=0), not published XMSS code.
fn pf(k: &Hash, id: &Identifier, q: usize, a: usize, b: usize) -> Hash {
    prf(
        k,
        &[
            b"PRAWNS-F-v1",
            id,
            &(q as u32).to_be_bytes(),
            &(a as u32).to_be_bytes(),
            &(b as u32).to_be_bytes(),
        ],
    )
}
fn ph(k: &Hash, id: &Identifier, q: usize, a: usize, b: usize, j: u64, m: &[u8]) -> Hash {
    sha256(&[
        b"PRAWNS-mask-v1",
        k,
        id,
        &(q as u32).to_be_bytes(),
        &(a as u32).to_be_bytes(),
        &(b as u32).to_be_bytes(),
        &j.to_be_bytes(),
        &(m.len() as u32).to_be_bytes(),
        m,
    ])
}
struct PKeys {
    base: Vec<(u64, Hash)>,
    out: Vec<Hash>,
    incoming: Vec<Hash>,
}
impl Drop for PKeys {
    fn drop(&mut self) {
        for (_, k) in &mut self.base {
            cleanse(k)
        }
        for k in self.out.iter_mut().chain(self.incoming.iter_mut()) {
            cleanse(k)
        }
    }
}
pub struct PrawnsTrustee {
    c: Config,
    id: Identifier,
    i: usize,
    keys: Vec<PKeys>,
    state: State,
}
pub struct PrawnsPublic {
    c: Config,
    pub tree: Tree,
    tables: Vec<Vec<Hash>>,
    key_instances: usize,
}
impl PrawnsTrustee {
    fn eval(&self, q: usize, a: usize, b: usize, j: u64, m: &[u8]) -> Result<Hash> {
        self.c.request(q, m)?;
        self.c.quorum(j)?;
        if j & (1 << self.i) == 0 || a >= self.c.p() || b > self.c.b() {
            return Err("PRF index/member");
        }
        let k = &self.keys[if self.keys.len() == 1 { 0 } else { q }];
        let mut y = ZERO;
        for (s, key) in &k.base {
            if (j & !s).trailing_zeros() as usize == self.i {
                xor(&mut y, &pf(key, &self.id, q, a, b))
            }
        }
        for u in ids(j, self.c.n) {
            if u != self.i {
                xor(&mut y, &ph(&k.out[u], &self.id, q, a, b, j, m));
                xor(
                    &mut y,
                    &ph(
                        &k.incoming[if u < self.i { u } else { u - 1 }],
                        &self.id,
                        q,
                        a,
                        b,
                        j,
                        m,
                    ),
                )
            }
        }
        Ok(y)
    }
    pub fn sign(&self, q: usize, m: &[u8], j: u64, approved: bool) -> Result<Share> {
        self.c.request(q, m)?;
        self.c.quorum(j)?;
        if !approved || j & (1 << self.i) == 0 {
            return Err("not approved/member");
        }
        self.state.claim(q, 1, &[])?;
        let words = ds(self.c, &self.id, q, &ZERO, m)
            .iter()
            .enumerate()
            .map(|(a, &b)| self.eval(q, a, b as usize, j, m))
            .collect::<Result<Vec<_>>>()?;
        Ok(Share {
            i: self.i,
            q,
            j,
            words,
        })
    }
}
impl PrawnsPublic {
    pub fn bytes(&self) -> usize {
        32 * self.c.cells() * self.c.cap() + 32 * (2 * self.c.cap() - 1) + 56
    }
    pub fn private_bytes(&self) -> usize {
        32 * self.c.n
            * self.key_instances
            * (choose(self.c.n - 1, self.c.t - 1) as usize + 2 * self.c.n - 1)
    }
    pub fn combine(&self, q: usize, m: &[u8], j: u64, s: &[Share]) -> Result<Vec<u8>> {
        self.c.request(q, m)?;
        let v = collect(self.c, q, j, s, self.c.p())?;
        let mut cut = vec![];
        for (a, b) in ds(self.c, &self.tree.key.id, q, &ZERO, m)
            .into_iter()
            .enumerate()
        {
            let b = b as usize;
            let mut y = if b == 0 {
                ZERO
            } else {
                self.tables[q][a * self.c.b() + b - 1]
            };
            if b != self.c.b() {
                for x in &v {
                    xor(&mut y, &x.words[a])
                }
            }
            cut.push(y)
        }
        sign_out(
            &self.tree.key,
            q,
            &ZERO,
            m,
            &cut,
            &self.tree.path(q as u32)?,
        )
    }
}
pub fn prawns_deal(c: Config, root: &Path) -> Result<(PrawnsPublic, Vec<PrawnsTrustee>)> {
    prawns_deal_inner(c, root, false)
}
/// Indexed-key cost normalization from SC-HBS v0.35, not a separately validated stateful security theorem.
pub fn prawns_deal_indexed(c: Config, root: &Path) -> Result<(PrawnsPublic, Vec<PrawnsTrustee>)> {
    prawns_deal_inner(c, root, true)
}
fn prawns_deal_inner(
    c: Config,
    root: &Path,
    indexed: bool,
) -> Result<(PrawnsPublic, Vec<PrawnsTrustee>)> {
    let c = c.check()?;
    let key_instances = if indexed { 1 } else { c.cap() };
    let count = choose(c.n, c.t - 1);
    let private = 32u128
        * c.n as u128
        * key_instances as u128
        * (choose(c.n - 1, c.t - 1) as u128 + 2 * c.n as u128 - 1);
    let calls = count as u128 * c.cap() as u128 * c.cells() as u128;
    if private > 512 * 1024 * 1024 || calls > 200_000_000 {
        return Err("PRAWNS preflight resource limit");
    };
    let sets = all_subsets(c.n, c.t - 1);
    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
    let id = random_id(&mut rng)?;
    let mut trustees = states(c, root)?
        .into_iter()
        .enumerate()
        .map(|(i, state)| PrawnsTrustee {
            c,
            id,
            i,
            state,
            keys: vec![],
        })
        .collect::<Vec<_>>();
    let mut tables = vec![];
    let mut ends = vec![];
    let mut master: Vec<(u64, Hash)> = vec![];
    let mut pairs: Vec<Hash> = vec![];
    for q in 0..c.cap() {
        if q == 0 || !indexed {
            for (_, k) in &mut master {
                cleanse(k)
            }
            for k in &mut pairs {
                cleanse(k)
            }
            master = sets
                .iter()
                .map(|s| Ok((*s, rand(&mut rng)?)))
                .collect::<Result<Vec<(u64, Hash)>>>()?;
            pairs = (0..c.n * c.n)
                .map(|_| rand(&mut rng))
                .collect::<Result<Vec<Hash>>>()?;
        }
        let mut table = vec![];
        let mut ep = vec![];
        for a in 0..c.p() {
            let base = |b| {
                let mut y = ZERO;
                for (_, k) in &master {
                    xor(&mut y, &pf(k, &id, q, a, b))
                }
                y
            };
            let mut x = base(0);
            for b in 1..=c.b() {
                x = lms::chain_step(&id, q as u32, a as u16, (b - 1) as u8, &x);
                if b == c.b() {
                    table.push(x);
                    ep.push(x)
                } else {
                    let mut y = base(b);
                    xor(&mut y, &x);
                    table.push(y)
                }
            }
            cleanse(&mut x)
        }
        if q == 0 || !indexed {
            for tr in &mut trustees {
                let i = tr.i;
                tr.keys.push(PKeys {
                    base: master
                        .iter()
                        .filter(|(s, _)| s & (1 << i) == 0)
                        .copied()
                        .collect(),
                    out: (0..c.n).map(|j| pairs[i * c.n + j]).collect(),
                    incoming: (0..c.n)
                        .filter(|&j| j != i)
                        .map(|j| pairs[j * c.n + i])
                        .collect(),
                })
            }
        }
        tables.push(table);
        ends.push(ep)
    }
    for (_, k) in &mut master {
        cleanse(k)
    }
    for k in &mut pairs {
        cleanse(k)
    }
    let tree = tree_from(c, id, &ends)?;
    Ok((
        PrawnsPublic {
            c,
            tree,
            tables,
            key_instances,
        },
        trustees,
    ))
}

/// Native LMS reference using the RFC 8554 Appendix A pseudorandom chain starts.
pub fn native_trial(
    c: Config,
    root: &Path,
    m: &[u8],
    q: usize,
) -> Result<(Vec<u8>, [u8; 56], f64, f64)> {
    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
    let id = random_id(&mut rng)?;
    let seed = schbs_core::hash::Secret32::random(&mut rng).map_err(|_| "entropy")?;
    let start = |q: usize, a: usize| {
        sha256(&[
            &id,
            &(q as u32).to_be_bytes(),
            &(a as u16).to_be_bytes(),
            &[0xff],
            seed.bytes(),
        ])
    };
    let st = Instant::now();
    let mut ends = vec![];
    for q in 0..c.cap() {
        let mut e = vec![];
        for a in 0..c.p() {
            let mut x = start(q, a);
            e.push(lms::advance(&id, q as u32, a as u16, 0, c.b() as u8, x)?);
            cleanse(&mut x)
        }
        ends.push(e)
    }
    let tree = tree_from(c, id, &ends)?;
    let s = states(Config { n: 1, ..c }, root)?.remove(0);
    let setup = st.elapsed().as_secs_f64();
    let st = Instant::now();
    s.claim(q, 1, &[])?;
    let r = rand(&mut rng)?;
    let cut = ds(c, &id, q, &r, m)
        .iter()
        .enumerate()
        .map(|(a, &b)| lms::advance(&id, q as u32, a as u16, 0, b, start(q, a)))
        .collect::<Result<Vec<_>>>()?;
    let sig = sign_out(&tree.key, q, &r, m, &cut, &tree.path(q as u32)?)?;
    Ok((sig, tree.key.encode(), setup, st.elapsed().as_secs_f64()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use schbs_core::lms::Ots;
    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Self {
            let mut rng = OsRandom::new().unwrap();
            let key = rand(&mut rng).unwrap();
            let d = std::env::temp_dir().join(format!(
                "baseline-{}-{}",
                std::process::id(),
                u64::from_be_bytes(key[..8].try_into().unwrap())
            ));
            Self(d)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn cfg() -> Config {
        Config {
            n: 4,
            t: 3,
            f: 1,
            native: Lms::new(5, Ots::W4).unwrap(),
        }
    }
    #[test]
    fn hmac_known_answer() {
        let k = [0x0b; 32];
        let got = prf(&k, &[b"Hi There"]);
        let hex = got.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex,
            "198a607eb44bfbc69903a0f1cf2bbdc5ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
        );
    }
    #[test]
    fn haystack_shards_and_state() {
        let root = Tmp::new();
        let c = cfg();
        let (p, ts) = hay_deal(c, &root.0, false).unwrap();
        let m = b"authorized message";
        assert_eq!(
            (0..c.cap())
                .map(|q| p.coalition(q))
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            4
        );
        for q in 0..4 {
            let j = p.coalition(q);
            let u = ids(j, c.n).collect::<Vec<_>>();
            let wrong = (0..c.n).find(|i| j & (1 << i) == 0).unwrap();
            assert!(ts[wrong].first(q, m, true).is_err());
            assert!(ts[u[0]].second(q, &ZERO, &ZERO).is_err());
            let a = u
                .iter()
                .map(|&i| ts[i].first(q, m, true).unwrap())
                .collect::<Vec<_>>();
            assert!(ts[u[0]].first(q, b"conflicting", true).is_err());
            assert!(p.prepare(q, &a[..2]).is_err());
            let (r, ch) = p.prepare(q, &a).unwrap();
            let b = u
                .iter()
                .enumerate()
                .map(|(k, &i)| ts[i].second(q, &r, &ch[k]).unwrap())
                .collect::<Vec<_>>();
            assert!(p.combine(q, m, &r, &b).is_ok());
            assert!(p.combine(q, b"different", &r, &b).is_err());
            assert!(ts[u[0]].second(q, &r, &ch[0]).is_err());
            let mut bad = b.clone();
            bad[0].words[0][0] ^= 1;
            assert!(p.combine(q, m, &r, &bad).is_err());
        }
        let q = 4;
        let j = p.coalition(q);
        let u = ids(j, c.n).collect::<Vec<_>>();
        let a = u
            .iter()
            .map(|&i| ts[i].first(q, m, true).unwrap())
            .collect::<Vec<_>>();
        let (r, ch) = p.prepare(q, &a).unwrap();
        let mut wrong = ch[0];
        wrong[0] ^= 1;
        assert!(ts[u[0]].second(q, &r, &wrong).is_err());
        assert!(ts[u[0]].second(q, &r, &ch[0]).is_err());
    }
    #[test]
    fn aspen_correctness() {
        let root = Tmp::new();
        let c = cfg();
        let (p, ts) = aspen_deal(c, &root.0).unwrap();
        let m = b"message";
        for q in 0..4 {
            let j = quorum_for(c, q);
            let mut s = ids(j, c.n)
                .map(|i| ts[i].sign(q, m, j, true).unwrap())
                .collect::<Vec<_>>();
            assert!(p.combine(q, m, j, &s).is_ok());
            assert!(p.combine(q, m, j, &s[..2]).is_err());
            assert!(ts[s[0].i].sign(q, m, j, true).is_err());
            s[1] = s[0].clone();
            assert!(p.combine(q, m, j, &s).is_err());
        }
    }
    #[test]
    fn prawns_pair_masks_and_state() {
        let root = Tmp::new();
        let c = cfg();
        let (p, ts) = prawns_deal(c, &root.0).unwrap();
        let m = b"message";
        let mut expected = None;
        for j in all_subsets(c.n, c.t) {
            let mut z = ZERO;
            for i in ids(j, c.n) {
                xor(&mut z, &ts[i].eval(0, 0, 0, j, m).unwrap())
            }
            if let Some(e) = expected {
                assert_eq!(z, e)
            } else {
                expected = Some(z)
            }
            let mut bad = ZERO;
            for (k, i) in ids(j, c.n).enumerate() {
                xor(
                    &mut bad,
                    &ts[i]
                        .eval(0, 0, 0, j, if k == 0 { b"different" } else { m })
                        .unwrap(),
                )
            }
            assert_ne!(z, bad);
        }
        for q in 0..4 {
            let j = quorum_for(c, q);
            let s = ids(j, c.n)
                .map(|i| ts[i].sign(q, m, j, true).unwrap())
                .collect::<Vec<_>>();
            assert!(p.combine(q, m, j, &s).is_ok());
            assert!(p.combine(q, m, j, &s[..2]).is_err());
            assert!(p.combine(q, b"different", j, &s).is_err());
            assert!(ts[s[0].i].sign(q, m, j, true).is_err());
            let mut bad = s.clone();
            bad[0].words[0][0] ^= 1;
            if ds(c, &p.tree.key.id, q, &ZERO, m)[0] as usize != c.b() {
                assert!(p.combine(q, m, j, &bad).is_err());
            }
        }
    }
    #[test]
    fn prawns_indexed_and_master_identity() {
        for indexed in [false, true] {
            let root = Tmp::new();
            let c = cfg();
            let (p, ts) = if indexed {
                prawns_deal_indexed(c, &root.0).unwrap()
            } else {
                prawns_deal(c, &root.0).unwrap()
            };
            let q = 7;
            let m = b"benchmark context";
            let slot = if indexed { 0 } else { q };
            let keys = ts
                .iter()
                .flat_map(|x| x.keys[slot].base.iter())
                .copied()
                .collect::<std::collections::BTreeMap<_, _>>();
            assert_eq!(keys.len(), choose(c.n, c.t - 1) as usize);
            let mut master = ZERO;
            for k in keys.values() {
                xor(&mut master, &pf(k, &p.tree.key.id, q, 0, 0))
            }
            for j in all_subsets(c.n, c.t) {
                let mut got = ZERO;
                for i in ids(j, c.n) {
                    xor(&mut got, &ts[i].eval(q, 0, 0, j, m).unwrap())
                }
                assert_eq!(got, master)
            }
            let j = quorum_for(c, 0);
            let other = quorum_for(c, 1);
            let i = ids(j & other, c.n).next().unwrap();
            let target = ds(c, &p.tree.key.id, q, &ZERO, m);
            let shares = ids(j, c.n)
                .map(|k| Share {
                    i: k,
                    q,
                    j,
                    words: target
                        .iter()
                        .enumerate()
                        .map(|(a, &b)| {
                            ts[k]
                                .eval(q, a, b as usize, if k == i { other } else { j }, m)
                                .unwrap()
                        })
                        .collect(),
                })
                .collect::<Vec<_>>();
            assert!(p.combine(q, m, j, &shares).is_err());
            let good = ids(j, c.n)
                .map(|k| ts[k].sign(q, m, j, true).unwrap())
                .collect::<Vec<_>>();
            assert!(p.combine(q, m, j, &good).is_ok());
        }
    }
    #[test]
    fn limits() {
        let c = Config {
            n: 40,
            t: 30,
            f: 10,
            native: Lms::new(10, Ots::W4).unwrap(),
        };
        let r = Tmp::new();
        assert!(prawns_deal(c, &r.0).is_err());
        assert!(hay_deal(c, &r.0, false).is_err());
        assert!(aspen_deal(c, &r.0).is_err());
        assert!(!r.0.exists());
    }
}

pub mod disk;
mod disk_state;
