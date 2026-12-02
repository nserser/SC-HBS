//! Deterministic [490,256,>=57] shortened primitive BCH. Column order: low coefficient first.
use crate::{
    Hash,
    field::{F9, Field},
};
use std::sync::OnceLock;
pub const M: usize = 490;
pub const V: usize = 29;
pub fn generator() -> Vec<u8> {
    let z = F9::new(2).unwrap();
    let mut powers = [F9::ONE; 511];
    for i in 1..511 {
        powers[i] = powers[i - 1].mul(z)
    }
    assert_eq!(powers[510].mul(z), F9::ONE);
    assert_ne!(powers[7], F9::ONE);
    assert_ne!(powers[73], F9::ONE);
    let mut roots = [false; 511];
    for i in 1..=56 {
        let mut j = i;
        for _ in 0..9 {
            roots[j] = true;
            j = (2 * j) % 511
        }
    }
    let mut g = vec![F9::ONE];
    for (i, &yes) in roots.iter().enumerate() {
        if yes {
            let mut next = vec![F9::ZERO; g.len() + 1];
            for j in 0..g.len() {
                next[j] = next[j].add(g[j].mul(powers[i]));
                next[j + 1] = next[j + 1].add(g[j]);
            }
            g = next;
        }
    }
    assert_eq!(g.len(), 235);
    g.iter()
        .map(|x| {
            assert!(x.value() <= 1);
            x.value() as u8
        })
        .collect()
}
fn rows() -> &'static [[u64; 8]; 256] {
    static R: OnceLock<[[u64; 8]; 256]> = OnceLock::new();
    R.get_or_init(|| {
        let g = generator();
        let mut rows = [[0u64; 8]; 256];
        for (i, row) in rows.iter_mut().enumerate() {
            // Shift the message monomial by 234; high 21 information positions shortened to zero.
            let mut c = [0u8; 490];
            c[234 + i] = 1;
            for k in (234..490).rev() {
                if c[k] != 0 {
                    for j in 0..235 {
                        c[k - 234 + j] ^= g[j];
                    }
                }
            }
            c[234 + i] = 1;
            for j in 0..490 {
                row[j / 64] |= (c[j] as u64) << (j % 64)
            }
        }
        for j in 0..490 {
            assert!(
                rows.iter().any(|r| (r[j / 64] >> (j % 64)) & 1 != 0),
                "zero column"
            )
        }
        rows
    })
}
pub fn encode(d: &Hash) -> [u8; M] {
    let mut r = [0u64; 8];
    for (i, row) in rows().iter().enumerate() {
        let mask = 0u64.wrapping_sub(((d[i / 8] >> (7 - i % 8)) & 1) as u64);
        for k in 0..8 {
            r[k] ^= row[k] & mask
        }
    }
    std::array::from_fn(|j| ((r[j / 64] >> (j % 64)) & 1) as u8)
}
/// E column supports used for free-XOR label expansion.
pub fn support(k: usize) -> Option<&'static [usize]> {
    static SUPPORTS: OnceLock<[Vec<usize>; M]> = OnceLock::new();
    let supports = SUPPORTS.get_or_init(|| {
        std::array::from_fn(|k| {
            (0..256)
                .filter(|&i| (rows()[i][k / 64] >> (k % 64)) & 1 != 0)
                .collect()
        })
    });
    supports.get(k).map(Vec::as_slice)
}
pub fn directions() -> [[F9; V]; M] {
    std::array::from_fn(|k| {
        let w = F9::new(k as u16).unwrap();
        let mut x = F9::ONE;
        std::array::from_fn(|_| {
            let y = x;
            x = x.mul(w);
            y
        })
    })
}
