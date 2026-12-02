//! Concrete single-instance encoding for v0.35. Fixed arity and fixed numerical lengths.
use crate::{Hash, Result, field::F9, hash::sha256, lms::Identifier, params::Profile};
#[derive(Clone, Copy, Debug)]
#[repr(u8)]
pub enum Domain {
    CBase = 1,
    COffset = 2,
    CMask = 3,
    CData = 4,
    CTag = 5,
    CRoot = 6,
    RSeedRandom = 16,
    RSeedCell = 17,
    RRawRandom = 18,
    RRawCell = 19,
    RTag = 20,
    RNode = 21,
    RCommit = 22,
    RecStart = 23,
    RecChain = 24,
    RecDigest = 25,
    RecCompress = 26,
    RecSeed = 27,
    RecRoot = 28,
}
#[derive(Clone, Copy)]
pub struct Namespace {
    pub native_id: Identifier,
    pub sid: Hash,
    pub profile: Profile,
}
impl Namespace {
    /// Address indices are (trustee,leaf,...) in the specified order; q-only for RCommit.
    /// This low-level routine checks shape; protocol callers must also enforce profile-specific bounds.
    pub fn hash(&self, d: Domain, ix: &[u32], x: &[u8]) -> Result<Hash> {
        use Domain::*;
        let (n, kind) = match d {
            CBase => (3, 0),
            COffset => (2, 0),
            CMask => (5, 0),
            CData => (5, 1),
            CTag => (4, 0),
            CRoot => (2, 2),
            RSeedRandom | RRawRandom | RecSeed => (2, 0),
            RSeedCell | RRawCell | RTag => (4, 0),
            RNode => (3, 3),
            RCommit => (1, 0),
            RecStart => (3, 0),
            RecChain => (4, 0),
            RecDigest => (2, 4),
            RecCompress => (2, 5),
            RecRoot => (2, 3),
        };
        let coded = (d as u8) < 16;
        if coded != (self.profile == Profile::Coded) || ix.len() != n {
            return Err("domain shape");
        };
        let good = match kind {
            0 => x.len() == 32,
            1 => [32, 64, 128, 256].contains(&x.len()),
            2 => [265, 266, 268, 272].iter().any(|u| x.len() == 64 * u),
            3 => x.len() == 64,
            4 => x.len() >= 32,
            5 => [265, 133, 67, 34].iter().any(|p| x.len() == 32 * p),
            _ => false,
        };
        if !good {
            return Err("domain input length");
        }
        let mut prefix = self.native_id;
        prefix[0] ^= 0x80;
        let mut a = [0u8; 20];
        for (i, v) in ix.iter().enumerate() {
            a[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes())
        }
        let p = if coded { 1 } else { 2 };
        // A complete first compression block contains only public address bytes.
        // RCommit has one index, so it deliberately does not use this path.
        if n >= 2 && crate::hash::backend() == crate::hash::Backend::Prefix {
            let mut first = [0u8; 64];
            first[..16].copy_from_slice(&prefix);
            first[16..24].copy_from_slice(&[b'S', b'C', b'H', b'B', b'S', 1, p, d as u8]);
            first[24..56].copy_from_slice(&self.sid);
            first[56..64].copy_from_slice(&a[..8]);
            return Ok(crate::hash::sha256_public_prefix(
                &first,
                &[&a[8..4 * n], x],
            ));
        }
        Ok(sha256(&[
            &prefix,
            b"SCHBS",
            &[1, p, d as u8],
            &self.sid,
            &a[..4 * n],
            x,
        ]))
    }
    pub fn raw9(&self, d: Domain, ix: &[u32], x: &[u8]) -> Result<F9> {
        if !matches!(d, Domain::CMask | Domain::CData) {
            return Err("not field domain");
        }
        let b = self.hash(d, ix, x)?;
        F9::new(u16::from_be_bytes([b[0], b[1]]) >> 7)
    }
    pub fn offset(&self, i: u32, q: u32, seed: &Hash) -> Result<Hash> {
        let mut d = self.hash(Domain::COffset, &[i, q], seed)?;
        d[31] |= 1;
        Ok(d)
    }
    pub fn receipt_statement(&self, i: u32, q: u32, m: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(48 + m.len());
        out.extend_from_slice(&self.sid);
        out.extend_from_slice(&i.to_be_bytes());
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&(m.len() as u64).to_be_bytes());
        out.extend_from_slice(m);
        out
    }
}
