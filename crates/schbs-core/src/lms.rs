//! RFC 8554 SHA256/N32/M32 LMS and LMOTS primitives. No standalone signing state.
//! Dealer chain material is deliberately not a reusable signing-key API.
use crate::{
    Hash, Result,
    hash::{OsRandom, cleanse, equal, sha256},
};
pub type Identifier = [u8; 16];
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Ots {
    W1,
    W2,
    W4,
    W8,
}
impl Ots {
    pub fn from_code(c: u32) -> Result<Self> {
        match c {
            1 => Ok(Self::W1),
            2 => Ok(Self::W2),
            3 => Ok(Self::W4),
            4 => Ok(Self::W8),
            _ => Err("LMOTS type"),
        }
    }
    pub fn code(self) -> u32 {
        match self {
            Self::W1 => 1,
            Self::W2 => 2,
            Self::W4 => 3,
            Self::W8 => 4,
        }
    }
    pub fn w(self) -> usize {
        1 << (self.code() - 1)
    }
    pub fn p(self) -> usize {
        match self {
            Self::W1 => 265,
            Self::W2 => 133,
            Self::W4 => 67,
            Self::W8 => 34,
        }
    }
    pub fn ls(self) -> usize {
        match self {
            Self::W1 => 7,
            Self::W2 => 6,
            Self::W4 => 4,
            Self::W8 => 0,
        }
    }
    pub fn b(self) -> u8 {
        ((1u16 << self.w()) - 1) as u8
    }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Lms {
    h: u8,
    ots: Ots,
}
impl Lms {
    pub fn new(h: u8, ots: Ots) -> Result<Self> {
        if [5, 10, 15, 20, 25].contains(&h) {
            Ok(Self { h, ots })
        } else {
            Err("LMS height")
        }
    }
    pub fn from_codes(l: u32, o: u32) -> Result<Self> {
        if !(5..=9).contains(&l) {
            return Err("LMS type");
        }
        Self::new((l as u8 - 4) * 5, Ots::from_code(o)?)
    }
    pub fn h(self) -> usize {
        self.h as usize
    }
    pub fn ots(self) -> Ots {
        self.ots
    }
    pub fn code(self) -> u32 {
        4 + self.h as u32 / 5
    }
    pub fn leaves(self) -> u32 {
        1 << self.h
    }
    pub fn sig_len(self) -> usize {
        12 + 32 * (1 + self.ots.p() + self.h())
    }
}
pub fn digits(ots: Ots, d: &Hash) -> Vec<u8> {
    let w = ots.w();
    let mut a = Vec::with_capacity(ots.p());
    for i in 0..256 / w {
        a.push((d[i * w / 8] >> (8 - w - (i * w) % 8)) & ots.b())
    }
    let checksum: u16 = a.iter().map(|&x| (ots.b() - x) as u16).sum::<u16>() << ots.ls();
    let c = checksum.to_be_bytes();
    for i in 0..ots.p() - 256 / w {
        a.push((c[i * w / 8] >> (8 - w - (i * w) % 8)) & ots.b())
    }
    a
}
pub fn beta(ots: Ots, d: &Hash) -> Vec<u8> {
    digits(ots, d)
        .iter()
        .flat_map(|&x| (0..ots.w()).rev().map(move |k| (x >> k) & 1))
        .collect()
}
pub fn digest(id: &Identifier, q: u32, r: &Hash, m: &[u8]) -> Hash {
    sha256(&[id, &q.to_be_bytes(), &[0x81, 0x81], r, m])
}
pub fn chain_step(id: &Identifier, q: u32, j: u16, l: u8, z: &Hash) -> Hash {
    let mut b = [0u8; 55];
    b[..16].copy_from_slice(id);
    b[16..20].copy_from_slice(&q.to_be_bytes());
    b[20..22].copy_from_slice(&j.to_be_bytes());
    b[22] = l;
    b[23..].copy_from_slice(z);
    let out = sha256(&[&b]);
    cleanse(&mut b);
    out
}
pub fn advance(id: &Identifier, q: u32, j: u16, start: u8, end: u8, mut z: Hash) -> Result<Hash> {
    if start > end {
        return Err("chain bounds");
    }
    for l in start..end {
        z = chain_step(id, q, j, l, &z)
    }
    Ok(z)
}
pub fn compress(id: &Identifier, q: u32, ots: Ots, ends: &[Hash]) -> Result<Hash> {
    if ends.len() != ots.p() {
        return Err("endpoint count");
    }
    let mut b = Vec::with_capacity(22 + 32 * ends.len());
    b.extend_from_slice(id);
    b.extend_from_slice(&q.to_be_bytes());
    b.extend_from_slice(&[0x80, 0x80]);
    for e in ends {
        b.extend_from_slice(e)
    }
    Ok(sha256(&[&b]))
}
pub fn leaf_hash(id: &Identifier, node: u32, key: &Hash) -> Hash {
    sha256(&[id, &node.to_be_bytes(), &[0x82, 0x82], key])
}
pub fn node_hash(id: &Identifier, node: u32, l: &Hash, r: &Hash) -> Hash {
    sha256(&[id, &node.to_be_bytes(), &[0x83, 0x83], l, r])
}
/// Complete per-leaf dealer workspace. Never serialize or distribute this object.
pub struct DealerLeaf {
    ots: Ots,
    cells: Vec<Hash>,
}
impl DealerLeaf {
    pub fn from_starts(id: &Identifier, q: u32, ots: Ots, starts: &[Hash]) -> Result<Self> {
        if starts.len() != ots.p() {
            return Err("start count");
        }
        let stride = ots.b() as usize + 1;
        let mut leaf = Self {
            ots,
            cells: Vec::with_capacity(ots.p() * stride),
        };
        for (j, s) in starts.iter().enumerate() {
            let mut z = *s;
            leaf.cells.push(z);
            for l in 0..ots.b() {
                z = chain_step(id, q, j as u16, l, &z);
                leaf.cells.push(z)
            }
            cleanse(&mut z)
        }
        Ok(leaf)
    }
    pub fn generate(
        id: &Identifier,
        q: u32,
        ots: Ots,
        rng: &mut OsRandom,
    ) -> std::io::Result<Self> {
        // A single bulk OS randomness request. RAII cleans on success and on unwind.
        struct Starts(Vec<Hash>);
        impl Drop for Starts {
            fn drop(&mut self) {
                for s in &mut self.0 {
                    cleanse(s)
                }
            }
        }
        let mut starts = Starts(vec![[0; 32]; ots.p()]);
        rng.fill(starts.0.as_flattened_mut())?;
        Ok(Self::from_starts(id, q, ots, &starts.0).expect("fixed count"))
    }
    pub fn cell(&self, j: usize, l: u8) -> Result<&Hash> {
        if j >= self.ots.p() || l > self.ots.b() {
            return Err("cell index");
        }
        Ok(&self.cells[j * (self.ots.b() as usize + 1) + l as usize])
    }
    pub fn endpoints(&self) -> Vec<Hash> {
        (0..self.ots.p())
            .map(|j| *self.cell(j, self.ots.b()).unwrap())
            .collect()
    }
}
impl Drop for DealerLeaf {
    fn drop(&mut self) {
        for s in &mut self.cells {
            cleanse(s)
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey {
    pub profile: Lms,
    pub id: Identifier,
    pub root: Hash,
}
impl PublicKey {
    pub fn encode(&self) -> [u8; 56] {
        let mut b = [0; 56];
        b[..4].copy_from_slice(&self.profile.code().to_be_bytes());
        b[4..8].copy_from_slice(&self.profile.ots.code().to_be_bytes());
        b[8..24].copy_from_slice(&self.id);
        b[24..].copy_from_slice(&self.root);
        b
    }
    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() != 56 {
            return Err("public key length");
        }
        Ok(Self {
            profile: Lms::from_codes(u32at(b, 0), u32at(b, 4))?,
            id: b[8..24].try_into().unwrap(),
            root: b[24..].try_into().unwrap(),
        })
    }
}
fn u32at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}
pub struct Tree {
    pub key: PublicKey,
    nodes: Vec<Hash>,
}
impl Tree {
    /// From genuine compressed public endpoint arrays; no private data is retained.
    pub fn from_keys(id: Identifier, p: Lms, keys: &[Hash]) -> Result<Self> {
        let n = p.leaves() as usize;
        if keys.len() != n {
            return Err("leaf count");
        }
        let mut nodes = vec![[0; 32]; 2 * n];
        for (q, k) in keys.iter().enumerate() {
            nodes[n + q] = leaf_hash(&id, (n + q) as u32, k)
        }
        for j in (1..n).rev() {
            nodes[j] = node_hash(&id, j as u32, &nodes[2 * j], &nodes[2 * j + 1])
        }
        Ok(Self {
            key: PublicKey {
                profile: p,
                id,
                root: nodes[1],
            },
            nodes,
        })
    }
    pub fn path(&self, q: u32) -> Result<Vec<Hash>> {
        if q >= self.key.profile.leaves() {
            return Err("leaf index");
        }
        let mut n = (self.key.profile.leaves() + q) as usize;
        let mut out = Vec::with_capacity(self.key.profile.h());
        while n > 1 {
            out.push(self.nodes[n ^ 1]);
            n >>= 1
        }
        Ok(out)
    }
}
/// Serialize only already reconstructed cut values. No secret key or authorization logic here.
pub fn serialize_signature(
    p: Lms,
    q: u32,
    r: &Hash,
    cut: &[Hash],
    path: &[Hash],
) -> Result<Vec<u8>> {
    if q >= p.leaves() || cut.len() != p.ots.p() || path.len() != p.h() {
        return Err("signature dimensions");
    }
    let mut b = Vec::with_capacity(p.sig_len());
    b.extend_from_slice(&q.to_be_bytes());
    b.extend_from_slice(&p.ots.code().to_be_bytes());
    b.extend_from_slice(r);
    for x in cut {
        b.extend_from_slice(x)
    }
    b.extend_from_slice(&p.code().to_be_bytes());
    for x in path {
        b.extend_from_slice(x)
    }
    Ok(b)
}
pub fn verify(pk: &PublicKey, m: &[u8], s: &[u8]) -> bool {
    let p = pk.profile;
    if s.len() != p.sig_len() {
        return false;
    }
    let q = u32at(s, 0);
    if q >= p.leaves() || u32at(s, 4) != p.ots.code() {
        return false;
    }
    let pos = 40 + 32 * p.ots.p();
    if u32at(s, pos) != p.code() {
        return false;
    }
    let r: &Hash = s[8..40].try_into().unwrap();
    let a = digits(p.ots, &digest(&pk.id, q, r, m));
    let mut ends = Vec::with_capacity(p.ots.p());
    for (j, &l) in a.iter().enumerate() {
        let z = s[40 + 32 * j..72 + 32 * j].try_into().unwrap();
        ends.push(advance(&pk.id, q, j as u16, l, p.ots.b(), z).unwrap())
    }
    let k = compress(&pk.id, q, p.ots, &ends).unwrap();
    let mut n = p.leaves() + q;
    let mut h = leaf_hash(&pk.id, n, &k);
    for x in s[pos + 4..].as_chunks::<32>().0 {
        h = if n & 1 == 0 {
            node_hash(&pk.id, n / 2, &h, x)
        } else {
            node_hash(&pk.id, n / 2, x, &h)
        };
        n >>= 1;
    }
    equal(&h, &pk.root)
}
