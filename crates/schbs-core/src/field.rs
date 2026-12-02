//! Polynomial bases: x^9+x^4+1; x^256+x^10+x^5+x^2+1.
use crate::{Hash, Result};
pub trait Field: Copy + Eq + std::fmt::Debug {
    const ZERO: Self;
    const ONE: Self;
    fn add(self, b: Self) -> Self;
    fn mul(self, b: Self) -> Self;
    fn inverse(self) -> Option<Self>;
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct F9(u16);
impl F9 {
    pub fn new(x: u16) -> Result<Self> {
        if x < 512 {
            Ok(Self(x))
        } else {
            Err("noncanonical F9")
        }
    }
    pub fn value(self) -> u16 {
        self.0
    }
}
impl Field for F9 {
    const ZERO: Self = Self(0);
    const ONE: Self = Self(1);
    fn add(self, b: Self) -> Self {
        Self(self.0 ^ b.0)
    }
    fn mul(self, b: Self) -> Self {
        let mut a = self.0;
        let mut r = 0;
        let mut y = b.0;
        for _ in 0..9 {
            r ^= a & 0u16.wrapping_sub(y & 1);
            let top = a >> 8;
            a = ((a << 1) & 511) ^ (0x11 & 0u16.wrapping_sub(top));
            y >>= 1;
        }
        Self(r)
    }
    fn inverse(self) -> Option<Self> {
        if self == Self::ZERO {
            return None;
        }
        let mut r = Self::ONE;
        for k in (0..9).rev() {
            r = r.mul(r);
            if (510 >> k) & 1 == 1 {
                r = r.mul(self)
            }
        }
        Some(r)
    }
}
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct F256([u64; 4]);
impl F256 {
    pub fn from_u64(x: u64) -> Self {
        Self([x, 0, 0, 0])
    }
    pub fn from_bytes(b: Hash) -> Self {
        let mut a = [0; 4];
        for i in 0..4 {
            a[i] = u64::from_be_bytes(b[24 - 8 * i..32 - 8 * i].try_into().unwrap())
        }
        Self(a)
    }
    pub fn to_bytes(self) -> Hash {
        let mut b = [0; 32];
        for i in 0..4 {
            b[24 - 8 * i..32 - 8 * i].copy_from_slice(&self.0[i].to_be_bytes())
        }
        b
    }
    pub fn mul_portable(self, b: Self) -> Self {
        let mut a = self.0;
        let mut r = [0; 4];
        for limb in b.0 {
            let mut y = limb;
            for _ in 0..64 {
                let mask = 0u64.wrapping_sub(y & 1);
                for j in 0..4 {
                    r[j] ^= a[j] & mask
                }
                let hi = a[3] >> 63;
                for j in (1..4).rev() {
                    a[j] = (a[j] << 1) | (a[j - 1] >> 63)
                }
                a[0] = (a[0] << 1) ^ (0x425 & 0u64.wrapping_sub(hi));
                y >>= 1;
            }
        }
        Self(r)
    }
    pub fn acceleration() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            std::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            false
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
unsafe fn clmul(a: F256, b: F256) -> F256 {
    use std::arch::x86_64::*;
    let mut p = [0u64; 8];
    for i in 0..4 {
        for j in 0..4 {
            let c = _mm_clmulepi64_si128::<0>(
                _mm_set_epi64x(0, a.0[i] as i64),
                _mm_set_epi64x(0, b.0[j] as i64),
            );
            let v: [u64; 2] = unsafe { std::mem::transmute(c) };
            p[i + j] ^= v[0];
            p[i + j + 1] ^= v[1];
        }
    }
    // Fold high half by sparse polynomial 1+x^2+x^5+x^10, then fold <=10 overflow bits.
    let high = [p[4], p[5], p[6], p[7]];
    let mut r = [p[0], p[1], p[2], p[3]];
    let mut overflow = 0;
    for i in 0..4 {
        r[i] ^= high[i];
        for s in [2, 5, 10] {
            r[i] ^= high[i] << s;
            if i < 3 {
                r[i + 1] ^= high[i] >> (64 - s)
            } else {
                overflow ^= high[i] >> (64 - s)
            }
        }
    }
    r[0] ^= overflow ^ (overflow << 2) ^ (overflow << 5) ^ (overflow << 10);
    F256(r)
}
impl Field for F256 {
    const ZERO: Self = Self([0; 4]);
    const ONE: Self = Self([1, 0, 0, 0]);
    fn add(self, b: Self) -> Self {
        Self(std::array::from_fn(|i| self.0[i] ^ b.0[i]))
    }
    fn mul(self, b: Self) -> Self {
        #[cfg(target_arch = "x86_64")]
        if Self::acceleration() {
            return unsafe { clmul(self, b) };
        }
        self.mul_portable(b)
    }
    fn inverse(self) -> Option<Self> {
        if self == Self::ZERO {
            return None;
        } // public interpolation denominators only; zero check is not constant time
        let mut r = self;
        for _ in 0..254 {
            r = r.mul(r).mul(self)
        }
        Some(r.mul(r))
    }
}
/// All points are public. Batch inversion uses one field inverse, then prefix/suffix products.
pub fn weights<F: Field>(xs: &[F], at: F) -> Result<Vec<F>> {
    if xs.is_empty() {
        return Err("empty points");
    }
    for i in 0..xs.len() {
        if xs[..i].contains(&xs[i]) {
            return Err("duplicate point");
        }
    }
    if let Some(i) = xs.iter().position(|&x| x == at) {
        let mut r = vec![F::ZERO; xs.len()];
        r[i] = F::ONE;
        return Ok(r);
    }
    let mut den = vec![F::ONE; xs.len()];
    let mut num = vec![F::ONE; xs.len()];
    for i in 0..xs.len() {
        for j in 0..xs.len() {
            if i != j {
                den[i] = den[i].mul(xs[i].add(xs[j]));
                num[i] = num[i].mul(at.add(xs[j]));
            }
        }
    }
    let mut pref = vec![F::ONE; xs.len() + 1];
    for i in 0..xs.len() {
        pref[i + 1] = pref[i].mul(den[i]);
    }
    let mut inv = pref[xs.len()].inverse().ok_or("zero denominator")?;
    let mut out = vec![F::ZERO; xs.len()];
    for i in (0..xs.len()).rev() {
        out[i] = num[i].mul(pref[i].mul(inv));
        inv = inv.mul(den[i]);
    }
    Ok(out)
}
pub fn dot<F: Field>(a: &[F], b: &[F]) -> Result<F> {
    if a.len() != b.len() {
        return Err("length mismatch");
    }
    Ok(a.iter().zip(b).fold(F::ZERO, |s, (&x, &y)| s.add(x.mul(y))))
}
