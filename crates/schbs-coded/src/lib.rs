//! SC-HBS coded protocol, paper v0.35 Section 5. Research implementation.
#![deny(unsafe_op_in_unsafe_fn)]
use schbs_core::{
    Hash, Result,
    domains::{Domain, Namespace},
    field::{F9, Field},
    hash::cleanse,
    lms::Lms,
    params::{Config, Profile},
};
mod linear;
pub mod protocol;
pub mod repository;
mod state;
mod wire;
pub use protocol::{Opening, Trustee, check_decode, combine};
pub use repository::{Provision, Repository, TrusteeView, dealer};
pub const MAX_MESSAGE: usize = 1 << 20;
#[derive(Clone, Copy, Debug)]
pub struct Parameters {
    pub n: u16,
    pub t: u16,
    pub f: u16,
    pub native: Lms,
}
impl Parameters {
    pub fn validate(self) -> Result<Self> {
        Config {
            profile: Profile::Coded,
            n: self.n,
            t: self.t,
            r: 0,
            f: self.f,
            native: self.native,
        }
        .validate()?;
        if self.n > 128 || ![5, 10].contains(&self.native.h()) {
            return Err("implementation profile limits");
        };
        Ok(self)
    }
    pub fn cap(self) -> u32 {
        self.native.leaves()
    }
    pub fn u(self) -> usize {
        self.native.ots().p() * self.native.ots().w()
    }
    pub fn a(self) -> usize {
        (self.n - self.t + 1) as usize
    }
    pub fn check(self, i: u32, q: u32) -> Result<()> {
        if i == 0 || i > self.n as u32 || q >= self.cap() {
            Err("identity or leaf")
        } else {
            Ok(())
        }
    }
    pub fn fields(self) -> usize {
        self.native.ots().p() * self.a() * (490 + self.native.ots().b() as usize * 29)
    }
    pub fn opening_len(self) -> usize {
        8 + 64 * self.u()
    }
}
fn h(ns: &Namespace, d: Domain, ix: &[u32], x: &[u8]) -> Hash {
    ns.hash(d, ix, x).expect("fixed protocol domain")
}
fn xor(a: &Hash, b: &Hash) -> Hash {
    std::array::from_fn(|i| a[i] ^ b[i])
}
// Raw rows use identical bytes to Namespace::hash, with a single contiguous EVP update.
// Fixed prefix for (domain,i,q,j); only public row coordinates and numerical input change.
struct RawAddress {
    b: [u8; 332],
    prefix: Option<schbs_core::hash::PublicPrefix>,
}
impl RawAddress {
    fn new(ns: &Namespace, d: Domain, i: u32, q: u32, j: u32) -> Self {
        assert!(matches!(d, Domain::CMask | Domain::CData));
        let mut b = [0; 332];
        b[..16].copy_from_slice(&ns.native_id);
        b[0] ^= 0x80;
        b[16..24].copy_from_slice(&[b'S', b'C', b'H', b'B', b'S', 1, 1, d as u8]);
        b[24..56].copy_from_slice(&ns.sid);
        for (k, v) in [i, q, j].into_iter().enumerate() {
            b[56 + 4 * k..60 + 4 * k].copy_from_slice(&v.to_be_bytes())
        }
        let prefix = (schbs_core::hash::backend() == schbs_core::hash::Backend::Prefix)
            .then(|| schbs_core::hash::PublicPrefix::new(b[..64].try_into().unwrap()));
        Self { b, prefix }
    }
    fn set_chain(&mut self, j: u32) {
        self.b[64..68].copy_from_slice(&j.to_be_bytes());
    }
    fn raw(&mut self, k: u32, e: u32, x: &[u8]) -> F9 {
        self.b[68..72].copy_from_slice(&k.to_be_bytes());
        self.b[72..76].copy_from_slice(&e.to_be_bytes());
        self.b[76..76 + x.len()].copy_from_slice(x);
        let mut z = match &self.prefix {
            Some(p) => p.hash(&self.b[64..76 + x.len()]),
            None => schbs_core::hash::sha256(&[&self.b[..76 + x.len()]]),
        };
        let y = F9::new(u16::from_be_bytes([z[0], z[1]]) >> 7).unwrap();
        cleanse(&mut z);
        y
    }
}
impl Drop for RawAddress {
    fn drop(&mut self) {
        cleanse(&mut self.b)
    }
}
struct Labels {
    base: Vec<Hash>,
    delta: Hash,
    code: Vec<Hash>,
}
impl Labels {
    fn new(ns: &Namespace, i: u32, q: u32, seed: &Hash, u: usize, with_code: bool) -> Self {
        let base: Vec<_> = (0..u)
            .map(|b| h(ns, Domain::CBase, &[i, q, b as u32], seed))
            .collect();
        let delta = ns.offset(i, q, seed).unwrap();
        let code = if with_code {
            code_labels(&base)
        } else {
            Vec::new()
        };
        Self { base, delta, code }
    }
}
impl Drop for Labels {
    fn drop(&mut self) {
        cleanse(self.base.as_flattened_mut());
        cleanse(self.code.as_flattened_mut());
        cleanse(&mut self.delta)
    }
}
fn code_labels(base: &[Hash]) -> Vec<Hash> {
    (0..490)
        .map(|k| {
            let mut x = [0; 32];
            for &b in schbs_core::bch::support(k).unwrap() {
                x = xor(&x, &base[b]);
            }
            x
        })
        .collect()
}
fn alpha(i: u32) -> F9 {
    F9::new(i as u16).unwrap()
}
// Best-effort clearing for temporary field arrays, no claim of erasure of compiler spills.
fn wipe_fields(x: &mut [F9]) {
    for v in x {
        unsafe { std::ptr::write_volatile(v, F9::ZERO) };
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_address_equivalence() {
        let ns = Namespace {
            native_id: [3; 16],
            sid: [4; 32],
            profile: Profile::Coded,
        };
        for (dom, len) in [
            (Domain::CMask, 32),
            (Domain::CData, 32),
            (Domain::CData, 64),
            (Domain::CData, 128),
            (Domain::CData, 256),
        ] {
            let x = vec![7; len];
            let mut a = RawAddress::new(&ns, dom, 2, 7, 9);
            assert_eq!(
                a.raw(10, 11, &x),
                ns.raw9(dom, &[2, 7, 9, 10, 11], &x).unwrap()
            );
        }
    }
}
