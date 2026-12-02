//! Proof-preserving arithmetic kernels; caller must authenticate all openings first.
use crate::{
    Result,
    field::{F9, Field, dot, weights},
};
/// Precompute public systematic interpolation weights. x[0] may be zero for protected data.
pub fn systematic<F: Field>(xs: &[F], ys: &[F], at: F, raw: F) -> Result<F> {
    Ok(dot(&weights(xs, at)?, ys)?.add(raw))
}
#[derive(Clone)]
pub struct Rows {
    pub data: Vec<F9>,
    pub masks: Vec<F9>,
}
fn check(rows: &[Rows], g: &[[F9; 29]], lambda: &[F9], alpha: &[F9]) -> Result<()> {
    if rows.is_empty()
        || rows.len() != lambda.len()
        || rows.len() != alpha.len()
        || g.is_empty()
        || rows
            .iter()
            .any(|r| r.data.len() != 29 || r.masks.len() != g.len())
    {
        return Err("reconstruction dimensions");
    }
    Ok(())
}
pub fn direct(rows: &[Rows], g: &[[F9; 29]], lambda: &[F9], alpha: &[F9]) -> Result<[F9; 29]> {
    check(rows, g, lambda, alpha)?;
    let mut out = [F9::ZERO; 29];
    for (i, r) in rows.iter().enumerate() {
        let mut a = [F9::ZERO; 29];
        for (j, d) in g.iter().enumerate() {
            for k in 0..29 {
                a[k] = a[k].add(d[k].mul(r.masks[j]))
            }
        }
        for k in 0..29 {
            out[k] = out[k].add(lambda[i].mul(r.data[k].add(alpha[i].mul(a[k]))))
        }
    }
    Ok(out)
}
pub fn fused(rows: &[Rows], g: &[[F9; 29]], lambda: &[F9], alpha: &[F9]) -> Result<[F9; 29]> {
    check(rows, g, lambda, alpha)?;
    let mut a = [F9::ZERO; 29];
    let mut b = vec![F9::ZERO; g.len()];
    for (i, r) in rows.iter().enumerate() {
        let w = lambda[i].mul(alpha[i]);
        for k in 0..29 {
            a[k] = a[k].add(lambda[i].mul(r.data[k]))
        }
        for j in 0..g.len() {
            b[j] = b[j].add(w.mul(r.masks[j]))
        }
    }
    for (j, d) in g.iter().enumerate() {
        for k in 0..29 {
            a[k] = a[k].add(d[k].mul(b[j]))
        }
    }
    Ok(a)
}
