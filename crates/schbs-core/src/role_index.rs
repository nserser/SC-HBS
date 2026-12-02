//! Public, authenticated gate-digest index. Separate from protocol hash domains.
//! The root is pinned by trusted provisioning, never taken from the index file.
use crate::{
    Hash, Result,
    hash::{equal, sha256},
};
use std::{fs::File, os::unix::fs::FileExt, path::Path};
fn leaf(pin: &Hash, q: u32, digest: &Hash) -> Hash {
    sha256(&[
        b"SCHBS-storage-index-leaf-v1",
        pin,
        &q.to_be_bytes(),
        digest,
    ])
}
fn parent(pin: &Hash, k: u32, l: &Hash, r: &Hash) -> Hash {
    sha256(&[b"SCHBS-storage-index-node-v1", pin, &k.to_be_bytes(), l, r])
}
/// Complete binary tree in heap order, slot zero unused. L is a power of two.
pub fn build(pin: &Hash, digests: &[Hash]) -> Result<Vec<Hash>> {
    let n = digests.len();
    if n == 0 || !n.is_power_of_two() || n > 1024 {
        return Err("index capacity");
    }
    let mut tree = vec![[0; 32]; 2 * n];
    for (q, d) in digests.iter().enumerate() {
        tree[n + q] = leaf(pin, q as u32, d);
    }
    for k in (1..n).rev() {
        tree[k] = parent(pin, k as u32, &tree[2 * k], &tree[2 * k + 1]);
    }
    Ok(tree)
}
/// Verify exact bytes used for this request, not a mutable file or caller flag.
pub fn verify(
    path: &Path,
    pin: &Hash,
    root: &Hash,
    capacity: u32,
    q: u32,
    digest: &Hash,
) -> Result<()> {
    if !capacity.is_power_of_two() || capacity > 1024 || q >= capacity {
        return Err("index leaf");
    }
    let f = File::open(path).map_err(|_| "index open")?;
    if f.metadata().map_err(|_| "index metadata")?.len() != 64 * capacity as u64 {
        return Err("index length");
    }
    let mut k = capacity + q;
    let mut z = leaf(pin, q, digest);
    while k > 1 {
        let mut sibling = [0; 32];
        f.read_exact_at(&mut sibling, 32 * (k ^ 1) as u64)
            .map_err(|_| "index read")?;
        z = if k & 1 == 0 {
            parent(pin, k / 2, &z, &sibling)
        } else {
            parent(pin, k / 2, &sibling, &z)
        };
        k /= 2;
    }
    if !equal(&z, root) {
        return Err("gate index authentication");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn index_exact_binding() {
        let p = std::env::temp_dir().join(format!("role-index-{}", std::process::id()));
        let pin = [4; 32];
        let ds: Vec<_> = (0..32).map(|i| [i; 32]).collect();
        let tr = build(&pin, &ds).unwrap();
        std::fs::write(&p, tr.as_flattened()).unwrap();
        for (i, d) in ds.iter().enumerate() {
            assert!(verify(&p, &pin, &tr[1], 32, i as u32, d).is_ok());
        }
        assert!(verify(&p, &pin, &tr[1], 32, 0, &ds[1]).is_err());
        assert!(verify(&p, &[3; 32], &tr[1], 32, 0, &ds[0]).is_err());
        assert!(verify(&p, &pin, &tr[1], 32, 32, &ds[0]).is_err());
        let mut bad = tr.clone();
        bad[33][0] ^= 1;
        std::fs::write(&p, bad.as_flattened()).unwrap();
        assert!(verify(&p, &pin, &tr[1], 32, 0, &ds[0]).is_err());
        std::fs::remove_file(p).unwrap();
    }
}
