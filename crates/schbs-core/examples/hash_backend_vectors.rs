use schbs_core::{
    Hash,
    domains::{Domain, Namespace},
    encoding::hex,
    hash::{PublicPrefix, sha256, sha256_public_prefix},
    params::Profile,
};
fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut x = seed ^ 0x9e3779b97f4a7c15;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}
fn emit(p: &[u8], s: &[u8], h: Hash) {
    println!("{} {}", hex(&[p, s].concat()), hex(&h));
}
fn main() {
    // Same-slot cache replacement, changing setup/identity/leaf and lengths including padding boundaries.
    let lens = [
        0, 1, 7, 31, 32, 40, 44, 55, 56, 63, 64, 65, 108, 140, 188, 268, 511, 512, 513, 1024,
    ];
    for i in 0..256u64 {
        let p: [u8; 64] = bytes(64, i).try_into().unwrap();
        let ctx = PublicPrefix::new(p);
        let ss: Vec<Vec<u8>> = lens
            .iter()
            .enumerate()
            .map(|(k, &n)| bytes(n, i * 41 + k as u64))
            .collect();
        let refs: Vec<_> = ss.iter().map(Vec::as_slice).collect();
        let mut batch = vec![[0; 32]; ss.len()];
        ctx.hash_batch(&refs, &mut batch);
        for (s, h) in ss.iter().zip(batch) {
            assert_eq!(h, ctx.hash(s));
            assert_eq!(h, sha256(&[&p, s]));
            let k = s.len() / 2;
            assert_eq!(h, sha256_public_prefix(&p, &[&s[..k], &s[k..]]));
            emit(&p, s, h);
        }
    }
    let mut cases: Vec<(Domain, usize, usize)> = vec![
        (Domain::CBase, 3, 32),
        (Domain::COffset, 2, 32),
        (Domain::CMask, 5, 32),
        (Domain::CTag, 4, 32),
        (Domain::CRoot, 2, 265 * 64),
        (Domain::CRoot, 2, 266 * 64),
        (Domain::CRoot, 2, 268 * 64),
        (Domain::CRoot, 2, 272 * 64),
        (Domain::RSeedRandom, 2, 32),
        (Domain::RSeedCell, 4, 32),
        (Domain::RRawRandom, 2, 32),
        (Domain::RRawCell, 4, 32),
        (Domain::RTag, 4, 32),
        (Domain::RNode, 3, 64),
        (Domain::RCommit, 1, 32),
        (Domain::RecStart, 3, 32),
        (Domain::RecChain, 4, 32),
        (Domain::RecDigest, 2, 32),
        (Domain::RecDigest, 2, 112),
        (Domain::RecDigest, 2, 8192),
        (Domain::RecSeed, 2, 32),
        (Domain::RecRoot, 2, 64),
    ];
    for n in [32, 64, 128, 256] {
        cases.push((Domain::CData, 5, n))
    }
    for n in [265, 133, 67, 34] {
        cases.push((Domain::RecCompress, 2, 32 * n))
    }
    for i in 0..16u64 {
        for &(d, n, len) in &cases {
            let coded = (d as u8) < 16;
            let ns = Namespace {
                native_id: bytes(16, i).try_into().unwrap(),
                sid: bytes(32, i + 17).try_into().unwrap(),
                profile: if coded { Profile::Coded } else { Profile::R2 },
            };
            let ix: Vec<_> = (0..n).map(|k| i as u32 * 111 + k as u32 * 73).collect();
            let x = bytes(len, i * 53 + d as u64);
            let mut head = ns.native_id.to_vec();
            head[0] ^= 128;
            head.extend_from_slice(b"SCHBS");
            head.extend_from_slice(&[1, if coded { 1 } else { 2 }, d as u8]);
            head.extend_from_slice(&ns.sid);
            for a in &ix {
                head.extend_from_slice(&a.to_be_bytes())
            }
            emit(&head, &x, ns.hash(d, &ix, &x).unwrap());
        }
    }
    // One long digest in addition to the protocol's parser limits.
    let x = bytes(1_048_576, 199);
    emit(b"large", &x, sha256(&[b"large", &x]));
}
