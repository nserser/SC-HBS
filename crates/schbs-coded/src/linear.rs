//! Fixed public linear maps, vectorized without secret-indexed memory.
use crate::{F9, Field};
pub struct Plan {
    inputs: usize,
    outputs: usize,
    blocks: usize,
    basis: Vec<[u16; 16]>,
}
impl Plan {
    pub fn new(rows: &[Vec<F9>]) -> Self {
        let outputs = rows.len();
        let inputs = rows[0].len();
        assert!(outputs > 0 && rows.iter().all(|r| r.len() == inputs));
        let blocks = outputs.div_ceil(16);
        let mut basis = Vec::with_capacity(inputs * blocks * 9);
        for k in 0..inputs {
            for b in 0..blocks {
                for j in 0..9 {
                    basis.push(std::array::from_fn(|l| {
                        rows.get(b * 16 + l)
                            .map_or(0, |r| r[k].mul(F9::new(1 << j).unwrap()).value())
                    }));
                }
            }
        }
        Self {
            inputs,
            outputs,
            blocks,
            basis,
        }
    }
    pub fn apply(&self, x: &[F9], out: &mut [F9]) {
        assert_eq!(x.len(), self.inputs);
        assert_eq!(out.len(), self.outputs);
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            unsafe { self.avx(x, out) };
            return;
        }
        self.portable(x, out)
    }
    fn portable(&self, x: &[F9], out: &mut [F9]) {
        out.fill(F9::ZERO);
        for (k, v) in x.iter().enumerate() {
            for b in 0..self.blocks {
                let mut z = [0u16; 16];
                for j in 0..9 {
                    let m = 0u16.wrapping_sub((v.value() >> j) & 1);
                    for (l, t) in z.iter_mut().enumerate() {
                        *t ^= m & self.basis[(k * self.blocks + b) * 9 + j][l];
                    }
                }
                for (l, t) in z.into_iter().enumerate() {
                    if b * 16 + l < out.len() {
                        out[b * 16 + l] = out[b * 16 + l].add(F9::new(t).unwrap());
                    }
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2")]
    unsafe fn avx(&self, x: &[F9], out: &mut [F9]) {
        use std::arch::x86_64::*;
        for b in 0..self.blocks {
            let mut acc = _mm256_setzero_si256();
            for (k, v) in x.iter().enumerate() {
                let v = v.value();
                let base = (k * self.blocks + b) * 9;
                for j in 0..9 {
                    let mask = _mm256_set1_epi16(0i16.wrapping_sub(((v >> j) & 1) as i16));
                    let table = unsafe { _mm256_loadu_si256(self.basis[base + j].as_ptr().cast()) };
                    acc = _mm256_xor_si256(acc, _mm256_and_si256(mask, table));
                }
            }
            let mut z = [0u16; 16];
            unsafe { _mm256_storeu_si256(z.as_mut_ptr().cast(), acc) };
            for (l, t) in z.into_iter().enumerate() {
                if b * 16 + l < out.len() {
                    out[b * 16 + l] = F9::new(t).unwrap();
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matrix_matches_scalar() {
        for n in [1, 11, 29, 33] {
            let rows: Vec<Vec<_>> = (0..n)
                .map(|i| {
                    (0..31)
                        .map(|j| F9::new(((i * 19 + j * 37 + 1) % 512) as u16).unwrap())
                        .collect()
                })
                .collect();
            let p = Plan::new(&rows);
            let x: Vec<_> = (0..31)
                .map(|i| F9::new((i * 71 % 512) as u16).unwrap())
                .collect();
            let mut a = vec![F9::ZERO; n];
            let mut b = a.clone();
            p.apply(&x, &mut a);
            p.portable(&x, &mut b);
            assert_eq!(a, b);
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(a[i], schbs_core::field::dot(row, &x).unwrap());
            }
        }
    }
}

/// Public runtime dispatch, deliberately defaults to the retained reference until calibrated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Arithmetic {
    Reference,
    Portable,
    Avx2,
    Gfni,
}
impl Arithmetic {
    pub(crate) fn selected() -> Self {
        let mode = match std::env::var("SCHBS_DEALER_ARITHMETIC").as_deref() {
            Ok("reference") | Err(std::env::VarError::NotPresent) => Self::Reference,
            Ok("portable") => Self::Portable,
            Ok("avx2") => Self::Avx2,
            Ok("gfni") => Self::Gfni,
            _ => panic!("invalid SCHBS_DEALER_ARITHMETIC"),
        };
        assert!(mode.available(), "requested arithmetic unavailable");
        mode
    }
    pub(crate) fn available(self) -> bool {
        match self {
            Self::Reference | Self::Portable => true,
            #[cfg(target_arch = "x86_64")]
            Self::Avx2 => std::is_x86_feature_detected!("avx2"),
            #[cfg(target_arch = "x86_64")]
            Self::Gfni => {
                std::is_x86_feature_detected!("avx2") && std::is_x86_feature_detected!("gfni")
            }
            #[cfg(not(target_arch = "x86_64"))]
            _ => false,
        }
    }
}
#[derive(Clone, Copy)]
struct Affine {
    lo: u64,
    hi: u64,
    top: u16,
}
impl Affine {
    fn new(a: F9) -> Self {
        let cols: [u16; 9] = std::array::from_fn(|j| a.mul(F9::new(1 << j).unwrap()).value());
        let mut lo = 0u64;
        let mut hi = 0u64;
        // GFNI output bit i uses matrix byte 7-i. High output only has bit zero.
        for (j, &v) in cols[..8].iter().enumerate() {
            for i in 0..8 {
                lo |= (((v >> i) & 1) as u64) << (8 * (7 - i) + j);
            }
            hi |= (((v >> 8) & 1) as u64) << (56 + j);
        }
        Self {
            lo,
            hi,
            top: cols[8],
        }
    }
}
#[derive(Clone, Copy)]
struct Nibbles {
    table: [[u8; 16]; 4],
    top: u16,
}
impl Nibbles {
    fn new(a: F9) -> Self {
        let table = std::array::from_fn(|k| {
            std::array::from_fn(|j| {
                let v = a.mul(F9::new((j as u16) << (4 * (k % 2))).unwrap()).value();
                (v >> (8 * (k / 2))) as u8
            })
        });
        Self {
            table,
            top: a.mul(F9::new(256).unwrap()).value(),
        }
    }
}
/// Matrix rows are contiguous; each vector batch is coefficient-major, samples contiguous.
/// No data-dependent memory indices. Padded lanes are zero and never serialized.
pub(crate) struct BatchPlan {
    inputs: usize,
    outputs: usize,
    mode: Arithmetic,
    coeff: Vec<F9>,
    affine: Vec<Affine>,
    nibble: Vec<Nibbles>,
}
macro_rules! batch_kernel {
    ($name:ident, $features:literal, $gfni:literal) => {
        #[cfg(target_arch = "x86_64")]
        #[target_feature(enable=$features)]
        unsafe fn $name(&self, x: &[F9], lanes: usize, out: &mut [F9]) {
            use std::arch::x86_64::*;
            // GFNI helper has its own target feature; call is monomorphic and only on GFNI hosts.
            // A public fixed loop clears the secret staging vectors, including on unwind.
            struct Scratch(Vec<[[u8; 32]; 2]>);
            impl Drop for Scratch {
                fn drop(&mut self) {
                    schbs_core::hash::cleanse(
                        self.0.as_mut_slice().as_flattened_mut().as_flattened_mut(),
                    );
                }
            }
            let mut scratch = Scratch(vec![[[0; 32]; 2]; self.inputs]);
            for base in (0..lanes).step_by(32) {
                let count = (lanes - base).min(32);
                for (j, v) in scratch.0.iter_mut().enumerate() {
                    for l in 0..32 {
                        let a = if l < count {
                            x[j * lanes + base + l].value()
                        } else {
                            0
                        };
                        v[0][l] = a as u8;
                        v[1][l] = 0u8.wrapping_sub((a >> 8) as u8);
                    }
                }
                for i in 0..self.outputs {
                    let mut lo = _mm256_setzero_si256();
                    let mut hi = lo;
                    for j in 0..self.inputs {
                        let u = unsafe { _mm256_loadu_si256(scratch.0[j][0].as_ptr().cast()) };
                        let m = unsafe { _mm256_loadu_si256(scratch.0[j][1].as_ptr().cast()) };
                        let index = i * self.inputs + j;
                        let (a, b, top) = if $gfni {
                            let c = self.affine[index];
                            let (a, b) = unsafe { affine_pair(u, c) };
                            (a, b, c.top)
                        } else {
                            let c = &self.nibble[index];
                            let mask = _mm256_set1_epi8(15);
                            let low = _mm256_and_si256(u, mask);
                            let high = _mm256_and_si256(_mm256_srli_epi16::<4>(u), mask);
                            let tab = |k: usize| unsafe {
                                _mm256_broadcastsi128_si256(_mm_loadu_si128(
                                    c.table[k].as_ptr().cast(),
                                ))
                            };
                            let a = _mm256_xor_si256(
                                _mm256_shuffle_epi8(tab(0), low),
                                _mm256_shuffle_epi8(tab(1), high),
                            );
                            let b = _mm256_xor_si256(
                                _mm256_shuffle_epi8(tab(2), low),
                                _mm256_shuffle_epi8(tab(3), high),
                            );
                            (a, b, c.top)
                        };
                        lo = _mm256_xor_si256(
                            lo,
                            _mm256_xor_si256(a, _mm256_and_si256(m, _mm256_set1_epi8(top as i8))),
                        );
                        hi = _mm256_xor_si256(
                            hi,
                            _mm256_xor_si256(
                                b,
                                _mm256_and_si256(m, _mm256_set1_epi8((top >> 8) as i8)),
                            ),
                        );
                    }
                    let mut a = [0u8; 32];
                    let mut b = [0u8; 32];
                    unsafe {
                        _mm256_storeu_si256(a.as_mut_ptr().cast(), lo);
                        _mm256_storeu_si256(b.as_mut_ptr().cast(), hi);
                    }
                    for l in 0..count {
                        out[i * lanes + base + l] =
                            F9::new(a[l] as u16 | ((b[l] as u16) << 8)).unwrap();
                    }
                    schbs_core::hash::cleanse(&mut a);
                    schbs_core::hash::cleanse(&mut b);
                }
            }
        }
    };
}
impl BatchPlan {
    pub(crate) fn new(rows: &[Vec<F9>], mode: Arithmetic) -> Self {
        assert!(mode.available() && mode != Arithmetic::Reference);
        let outputs = rows.len();
        let inputs = rows[0].len();
        assert!(inputs > 0 && rows.iter().all(|r| r.len() == inputs));
        let coeff: Vec<_> = rows.iter().flatten().copied().collect();
        let affine = if mode == Arithmetic::Gfni {
            coeff.iter().copied().map(Affine::new).collect()
        } else {
            Vec::new()
        };
        let nibble = if mode == Arithmetic::Avx2 {
            coeff.iter().copied().map(Nibbles::new).collect()
        } else {
            Vec::new()
        };
        Self {
            inputs,
            outputs,
            mode,
            coeff,
            affine,
            nibble,
        }
    }
    pub(crate) fn apply(&self, x: &[F9], lanes: usize, out: &mut [F9]) {
        assert_eq!(x.len(), self.inputs * lanes);
        assert_eq!(out.len(), self.outputs * lanes);
        match self.mode {
            #[cfg(target_arch = "x86_64")]
            Arithmetic::Gfni => unsafe { self.simd_gfni(x, lanes, out) },
            #[cfg(target_arch = "x86_64")]
            Arithmetic::Avx2 => unsafe { self.simd_avx2(x, lanes, out) },
            _ => {
                for (i, row) in self.coeff.chunks_exact(self.inputs).enumerate() {
                    for l in 0..lanes {
                        out[i * lanes + l] = row
                            .iter()
                            .enumerate()
                            .fold(F9::ZERO, |s, (j, &a)| s.add(a.mul(x[j * lanes + l])));
                    }
                }
            }
        }
    }
    batch_kernel!(simd_avx2, "avx2", false);
    batch_kernel!(simd_gfni, "avx2,gfni", true);
}
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2,gfni")]
#[inline]
unsafe fn affine_pair(
    u: std::arch::x86_64::__m256i,
    c: Affine,
) -> (std::arch::x86_64::__m256i, std::arch::x86_64::__m256i) {
    use std::arch::x86_64::*;
    (
        _mm256_gf2p8affine_epi64_epi8::<0>(u, _mm256_set1_epi64x(c.lo as i64)),
        _mm256_gf2p8affine_epi64_epi8::<0>(u, _mm256_set1_epi64x(c.hi as i64)),
    )
}
#[cfg(test)]
mod batch_tests {
    use super::*;
    fn independent_mul(a: u16, b: u16) -> u16 {
        let mut z = 0u32;
        for j in 0..9 {
            if b & (1 << j) != 0 {
                z ^= (a as u32) << j;
            }
        }
        for j in (9..=16).rev() {
            if z & (1 << j) != 0 {
                z ^= 0x211u32 << (j - 9);
            }
        }
        z as u16
    }
    #[test]
    fn all_field_products() {
        let x: Vec<_> = (0..512).map(|i| F9::new(i).unwrap()).collect();
        let rows: Vec<_> = x.iter().map(|&a| vec![a]).collect();
        for mode in [Arithmetic::Portable, Arithmetic::Avx2, Arithmetic::Gfni] {
            if !mode.available() {
                continue;
            }
            let p = BatchPlan::new(&rows, mode);
            let mut y = vec![F9::ZERO; 512 * 512];
            p.apply(&x, 512, &mut y);
            for (i, &a) in x.iter().enumerate() {
                for (j, &b) in x.iter().enumerate() {
                    assert_eq!(
                        y[i * 512 + j].value(),
                        independent_mul(a.value(), b.value()),
                        "{mode:?} {i} {j}"
                    );
                    assert_eq!(a.mul(b).value(), independent_mul(a.value(), b.value()));
                }
            }
        }
    }
    #[test]
    fn batch_tail_and_dense_maps() {
        for (inputs, outputs, lanes) in [
            (1, 1, 1),
            (29, 11, 490),
            (30, 11, 29),
            (490, 29, 40),
            (128, 65, 33),
            (3, 2, 31),
            (3, 2, 32),
            (3, 2, 64),
            (3, 2, 65),
        ] {
            let rows: Vec<Vec<_>> = (0..outputs)
                .map(|i| {
                    (0..inputs)
                        .map(|j| F9::new(((i * 19 + j * 37 + 1) % 512) as u16).unwrap())
                        .collect()
                })
                .collect();
            let x: Vec<_> = (0..inputs * lanes)
                .map(|i| F9::new(((i * 71 + i / 7) % 512) as u16).unwrap())
                .collect();
            let mut reference = vec![F9::ZERO; outputs * lanes];
            BatchPlan::new(&rows, Arithmetic::Portable).apply(&x, lanes, &mut reference);
            for mode in [Arithmetic::Avx2, Arithmetic::Gfni] {
                if mode.available() {
                    let mut y = reference.clone();
                    y.fill(F9::ZERO);
                    BatchPlan::new(&rows, mode).apply(&x, lanes, &mut y);
                    assert_eq!(y, reference, "{mode:?}");
                }
            }
            let p = Plan::new(&rows);
            for l in 0..lanes {
                let input: Vec<_> = (0..inputs).map(|i| x[i * lanes + l]).collect();
                let mut out = vec![F9::ZERO; outputs];
                p.apply(&input, &mut out);
                for i in 0..outputs {
                    assert_eq!(out[i], reference[i * lanes + l]);
                }
            }
        }
    }
}

/// The BCH direction rows are powers of the polynomial-basis encoding of a 9-bit
/// integer. Over characteristic two, the degree of the Boolean ANF of k^c is
/// at most popcount(c). We evaluate the transpose through 256 Boolean moments.
/// The exact public coefficient support is checked at construction time.
pub(crate) struct FactoredDirection {
    positions: Vec<usize>,
    groups: Vec<(Vec<usize>, usize, BatchPlan)>,
}
struct Sensitive(Vec<F9>);
impl Sensitive {
    fn zeros(n: usize) -> Self {
        Self(vec![F9::ZERO; n])
    }
}
impl Drop for Sensitive {
    fn drop(&mut self) {
        crate::wipe_fields(&mut self.0);
    }
}
impl FactoredDirection {
    pub(crate) fn new(mode: Arithmetic) -> Self {
        let mut positions: Vec<usize> = (0usize..512).filter(|x| x.count_ones() <= 4).collect();
        positions.sort_unstable_by_key(|x| (x.count_ones(), *x));
        assert_eq!(positions.len(), 256);
        let mut coeff = Vec::new();
        let mut powers = [F9::ONE; 512];
        for c in 0usize..29 {
            let mut a = powers;
            // Subset zeta transform (its own inverse in characteristic two).
            for b in 0..9 {
                for s in 0..512 {
                    if s & (1 << b) != 0 {
                        a[s] = a[s].add(a[s ^ (1 << b)]);
                    }
                }
            }
            // Every nonconstant monomial of weight <= popcount(c) occurs for this exact field and range.
            for (s, &v) in a.iter().enumerate() {
                let nonzero = if c == 0 {
                    s == 0
                } else {
                    s != 0 && s.count_ones() <= c.count_ones()
                };
                assert_eq!(
                    v != F9::ZERO,
                    nonzero,
                    "direction coefficient support {c} {s}"
                );
            }
            coeff.push(a);
            for (k, v) in powers.iter_mut().enumerate() {
                *v = v.mul(F9::new(k as u16).unwrap());
            }
        }
        let groups = (1..=4)
            .map(|degree| {
                let cs: Vec<usize> = (1usize..29).filter(|c| c.count_ones() == degree).collect();
                let end = positions.partition_point(|s| s.count_ones() <= degree);
                let rows: Vec<Vec<_>> = cs
                    .iter()
                    .map(|&c| positions[1..end].iter().map(|&s| coeff[c][s]).collect())
                    .collect();
                (cs, end, BatchPlan::new(&rows, mode))
            })
            .collect();
        Self { positions, groups }
    }
    pub(crate) fn apply(&self, x: &[F9], lanes: usize, out: &mut [F9]) {
        assert_eq!(x.len(), 490 * lanes);
        assert_eq!(out.len(), 29 * lanes);
        let mut z = Sensitive::zeros(512 * lanes);
        z.0[..x.len()].copy_from_slice(x);
        // Superset zeta transform. Fixed address schedule; zero padding 490..511.
        for b in 0..9 {
            let half = (1 << b) * lanes;
            for pair in z.0.chunks_exact_mut(2 * half) {
                let (lo, hi) = pair.split_at_mut(half);
                for (a, &v) in lo.iter_mut().zip(hi.iter()) {
                    *a = a.add(v);
                }
            }
        }
        let mut m = Sensitive::zeros(256 * lanes);
        for (i, &s) in self.positions.iter().enumerate() {
            m.0[i * lanes..(i + 1) * lanes].copy_from_slice(&z.0[s * lanes..(s + 1) * lanes]);
        }
        out[..lanes].copy_from_slice(&m.0[..lanes]);
        let mut scratch = Sensitive::zeros(29 * lanes);
        for (cs, end, plan) in &self.groups {
            plan.apply(
                &m.0[lanes..end * lanes],
                lanes,
                &mut scratch.0[..cs.len() * lanes],
            );
            for (j, &c) in cs.iter().enumerate() {
                out[c * lanes..(c + 1) * lanes]
                    .copy_from_slice(&scratch.0[j * lanes..(j + 1) * lanes]);
            }
        }
    }
}

pub(crate) enum DirectionPlan {
    Direct(BatchPlan),
    Factored(FactoredDirection),
}
impl DirectionPlan {
    pub(crate) fn new(rows: &[Vec<F9>], mode: Arithmetic, factor: bool) -> Self {
        if factor {
            Self::Factored(FactoredDirection::new(mode))
        } else {
            Self::Direct(BatchPlan::new(rows, mode))
        }
    }
    pub(crate) fn apply(&self, x: &[F9], lanes: usize, out: &mut [F9]) {
        match self {
            Self::Direct(p) => p.apply(x, lanes, out),
            Self::Factored(p) => p.apply(x, lanes, out),
        }
    }
}
#[cfg(test)]
mod direction_factor_tests {
    use super::*;
    #[test]
    fn factored_direction_all_basis_and_real_shape() {
        let g = schbs_core::bch::directions();
        let rows: Vec<Vec<_>> = (0..29).map(|c| g.iter().map(|x| x[c]).collect()).collect();
        for mode in [Arithmetic::Portable, Arithmetic::Avx2, Arithmetic::Gfni] {
            if !mode.available() {
                continue;
            }
            let p = FactoredDirection::new(mode);
            // Complete basis test, sufficient for all field vectors by F9-linearity.
            let mut basis = vec![F9::ZERO; 490 * 490];
            for i in 0..490 {
                basis[i * 490 + i] = F9::ONE;
            }
            let mut y = vec![F9::ZERO; 29 * 490];
            p.apply(&basis, 490, &mut y);
            assert_eq!(
                y,
                rows.iter().flatten().copied().collect::<Vec<_>>(),
                "{mode:?}"
            );
            for n in [1, 29, 32, 40, 65, 128] {
                let x: Vec<_> = (0..490 * n)
                    .map(|i| F9::new(((i * 97 + i / 13) % 512) as u16).unwrap())
                    .collect();
                let mut a = vec![F9::ZERO; 29 * n];
                let mut b = a.clone();
                p.apply(&x, n, &mut a);
                BatchPlan::new(&rows, Arithmetic::Portable).apply(&x, n, &mut b);
                assert_eq!(a, b, "{mode:?} n={n}");
            }
        }
    }
}
