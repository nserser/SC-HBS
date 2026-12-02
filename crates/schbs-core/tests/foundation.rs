use schbs_core::{
    bch,
    domains::{Domain, Namespace},
    encoding::{embed, hex, pack9, unembed, unpack9},
    field::{F9, F256, Field, dot, weights},
    hash::{OsRandom, Secret32, sha256},
    lms,
    params::{Config, Profile},
    sharing::{Rows, direct, fused, systematic},
    state::{CodedState, R2State},
};
fn f(x: u16) -> F9 {
    F9::new(x).unwrap()
}
#[test]
fn sha_known() {
    assert_eq!(
        hex(&sha256(&[b"abc"])),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(sha256(&[b"a", b"bc"]), sha256(&[b"abc"]));
    assert_eq!(
        hex(&sha256(&[])),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}
#[test]
fn os_random_smoke() {
    let mut r = OsRandom::new().unwrap();
    let a = Secret32::random(&mut r).unwrap();
    let b = Secret32::random(&mut r).unwrap();
    assert_ne!(a.bytes(), b.bytes());
}
#[test]
fn inverse9_all() {
    for i in 1..512 {
        let a = f(i);
        assert_eq!(a.mul(a.inverse().unwrap()), F9::ONE)
    }
    assert!(F9::ZERO.inverse().is_none());
    assert!(F9::new(512).is_err());
}
#[test]
fn gf256_differential() {
    for i in 0..2048u32 {
        let a = F256::from_bytes(sha256(&[b"A", &i.to_be_bytes()]));
        let b = F256::from_bytes(sha256(&[b"B", &i.to_be_bytes()]));
        assert_eq!(a.mul(b), a.mul_portable(b));
        assert_eq!(a.mul(b), b.mul(a));
        if i < 64 {
            assert_eq!(a.mul(a.inverse().unwrap()), F256::ONE)
        }
    }
    assert!(F256::ZERO.inverse().is_none());
    let a = F256::from_bytes([255; 32]);
    assert_eq!(a.mul(a), a.mul_portable(a));
}
#[test]
fn field_boundaries() {
    assert_eq!(f(256).mul(f(2)), f(17));
    let mut x = [0; 32];
    x[0] = 128;
    assert_eq!(
        F256::from_bytes(x).mul(F256::from_u64(2)),
        F256::from_u64(0x425)
    );
}
#[test]
fn embeddings() {
    for i in 0..256 {
        let mut b = [0; 32];
        b[i / 8] = 1 << (7 - i % 8);
        let a = embed(&b);
        assert_eq!(unembed(&a).unwrap(), b);
        assert_eq!(unpack9(&pack9(&a), 29).unwrap(), a);
    }
    let mut a = embed(&[255; 32]);
    a[28] = f(511);
    assert!(unembed(&a).is_err());
    assert!(unpack9(&[0, 1], 1).is_err());
    assert!(unpack9(&[0], 1).is_err());
    assert_eq!(unpack9(&[], 0).unwrap().len(), 0);
}
#[test]
fn interpolation_and_systematic() {
    let xs = [f(0), f(1), f(2)];
    let y = [f(88), f(101), f(22)];
    let mut pts = vec![];
    for i in 1..=4 {
        let x = f(i);
        let raw = f(i + 128);
        let correction = systematic(&xs, &y, x, raw).unwrap();
        pts.push(raw.add(correction));
    }
    for a in 0..4 {
        let ids: Vec<F9> = (0..4)
            .filter(|&i| i != a)
            .map(|i| f(i as u16 + 1))
            .collect();
        let vals: Vec<F9> = (0..4).filter(|&i| i != a).map(|i| pts[i]).collect();
        assert_eq!(dot(&weights(&ids, F9::ZERO).unwrap(), &vals).unwrap(), y[0]);
    }
    assert!(weights(&[f(1), f(1)], f(0)).is_err());
}
#[test]
fn scalar_sharing_30_of_40() {
    let xs: Vec<_> = (0..30).map(F256::from_u64).collect();
    let y: Vec<_> = (0..30u64)
        .map(|i| F256::from_bytes(sha256(&[&i.to_be_bytes()])))
        .collect();
    let shares: Vec<_> = (1..=40)
        .map(|i| {
            let x = F256::from_u64(i);
            let raw = F256::from_u64(i + 99);
            raw.add(systematic(&xs, &y, x, raw).unwrap())
        })
        .collect();
    for start in 0..=10 {
        let ids: Vec<_> = (start + 1..start + 31)
            .map(|i| F256::from_u64(i as u64))
            .collect();
        assert_eq!(
            dot(
                &weights(&ids, F256::ZERO).unwrap(),
                &shares[start..start + 30]
            )
            .unwrap(),
            y[0]
        );
    }
}
#[test]
fn bch_structure() {
    let g = bch::generator();
    assert_eq!(g.len(), 235);
    let mut columns = [0usize; 490];
    for i in 0..256 {
        let mut x = [0; 32];
        x[i / 8] = 1 << (7 - i % 8);
        let c = bch::encode(&x);
        assert_eq!(c[234 + i], 1);
        assert!(c.iter().filter(|&&b| b == 1).count() >= 57);
        for j in 0..490 {
            columns[j] += c[j] as usize;
            assert_eq!(bch::support(j).unwrap().contains(&i), c[j] == 1)
        }
    }
    assert!(columns.iter().all(|&x| x > 0));
    assert_eq!(bch::encode(&[0; 32]), [0; 490]);
}
#[test]
fn fused_equals_direct() {
    let g = bch::directions();
    let xs: Vec<_> = (1..=30).map(f).collect();
    let w = weights(&xs, F9::ZERO).unwrap();
    for j in 0..8 {
        let rows: Vec<_> = (0..30)
            .map(|i| Rows {
                data: (0..29).map(|k| f((i * 57 + k * 29 + j) % 512)).collect(),
                masks: (0..490)
                    .map(|k| f((i * 11 + k * 83 + j * 47) % 512))
                    .collect(),
            })
            .collect();
        assert_eq!(
            direct(&rows, &g, &w, &xs).unwrap(),
            fused(&rows, &g, &w, &xs).unwrap()
        );
    }
    assert!(fused(&[], &g, &[], &[]).is_err());
}
#[test]
fn digits_and_checksum() {
    for o in [lms::Ots::W1, lms::Ots::W2, lms::Ots::W4, lms::Ots::W8] {
        for d in [[0; 32], [255; 32], [0x35; 32]] {
            let a = lms::digits(o, &d);
            assert_eq!(a.len(), o.p());
            assert!(a.iter().any(|&v| v < o.b()));
            let beta = lms::beta(o, &d);
            for i in 0..256 {
                assert_eq!(beta[i], (d[i / 8] >> (7 - i % 8)) & 1)
            }
        }
    }
}
#[test]
fn native_lengths_and_rejection() {
    let p = lms::Lms::new(10, lms::Ots::W4).unwrap();
    assert_eq!(p.sig_len(), 2508);
    assert_eq!(p.code(), 6);
    let pk = lms::PublicKey {
        profile: p,
        id: [0; 16],
        root: [0; 32],
    };
    assert_eq!(lms::PublicKey::parse(&pk.encode()).unwrap(), pk);
    for n in [0, 1, 55, 57] {
        assert!(lms::PublicKey::parse(&vec![0; n]).is_err());
    }
    assert!(!lms::verify(&pk, b"m", &[]));
    assert!(lms::Lms::new(4, lms::Ots::W4).is_err());
}
#[test]
fn domain_shape() {
    let ns = Namespace {
        native_id: [3; 16],
        sid: [4; 32],
        profile: Profile::Coded,
    };
    let s = [1; 32];
    assert_ne!(
        ns.hash(Domain::CBase, &[1, 2, 3], &s).unwrap(),
        ns.hash(Domain::CBase, &[1, 2, 4], &s).unwrap()
    );
    assert_eq!(ns.offset(1, 2, &s).unwrap()[31] & 1, 1);
    assert!(ns.hash(Domain::RRawRandom, &[1, 2], &s).is_err());
    assert!(ns.hash(Domain::CBase, &[1, 2], &s).is_err());
    assert!(ns.hash(Domain::CBase, &[1, 2, 3], &s[..31]).is_err());
}
#[test]
fn thresholds_and_state() {
    let p = lms::Lms::new(10, lms::Ots::W4).unwrap();
    let c = Config {
        profile: Profile::R2,
        n: 40,
        t: 30,
        r: 30,
        f: 10,
        native: p,
    };
    assert_eq!(c.k().unwrap(), 3);
    assert!((Config { t: 25, ..c }).validate().is_err());
    assert!(
        (Config {
            r: 0,
            profile: Profile::Coded,
            ..c
        })
        .validate()
        .is_ok()
    );
    let d = [1; 32];
    let s = CodedState::default().next(5, d, 1024, true).unwrap();
    assert_eq!(s.next(5, d, 1024, true).unwrap(), s);
    assert!(s.next(5, [2; 32], 1024, true).is_err());
    assert!(s.next(4, d, 1024, true).is_err());
    assert!(s.next(1024, d, 1024, true).is_err());
    let r = R2State::default().next_second(2, 32, true, true).unwrap();
    assert!(r.next_second(2, 32, true, true).is_err());
    assert!(r.next_first(1, 32, true).is_ok());
    assert!(r.next_second(3, 32, true, false).is_err());
}

#[test]
fn free_xor_identity_all_code_positions() {
    let delta = sha256(&[b"fixture offset"]);
    let d = sha256(&[b"fixture context"]);
    let e = bch::encode(&d);
    let bases: Vec<_> = (0..256u32).map(|i| sha256(&[&i.to_be_bytes()])).collect();
    for (k, &encoded_bit) in e.iter().enumerate() {
        let mut actual = [0; 32];
        let mut expected = [0; 32];
        for &i in bch::support(k).unwrap() {
            let bit = (d[i / 8] >> (7 - i % 8)) & 1;
            for j in 0..32 {
                expected[j] ^= bases[i][j];
                actual[j] ^= bases[i][j] ^ (delta[j] & 0u8.wrapping_sub(bit));
            }
        }
        for j in 0..32 {
            expected[j] ^= delta[j] & 0u8.wrapping_sub(encoded_bit);
        }
        assert_eq!(actual, expected);
    }
}
#[test]
fn dealer_rng_native_cells() {
    let mut rng = OsRandom::new().unwrap();
    let id = [0; 16];
    let o = lms::Ots::W4;
    let leaf = lms::DealerLeaf::generate(&id, 0, o, &mut rng).unwrap();
    for j in 0..o.p() {
        for k in 0..o.b() {
            assert_eq!(
                lms::chain_step(&id, 0, j as u16, k, leaf.cell(j, k).unwrap()),
                *leaf.cell(j, k + 1).unwrap()
            );
        }
    }
    assert!(leaf.cell(o.p(), 0).is_err());
}
#[test]
fn domain_all_families() {
    use Domain::*;
    let c = Namespace {
        native_id: [3; 16],
        sid: [4; 32],
        profile: Profile::Coded,
    };
    let r = Namespace {
        profile: Profile::R2,
        ..c
    };
    let families = [
        (CBase, 3, 32),
        (COffset, 2, 32),
        (CMask, 5, 32),
        (CData, 5, 128),
        (CTag, 4, 32),
        (CRoot, 2, 268 * 64),
        (RSeedRandom, 2, 32),
        (RSeedCell, 4, 32),
        (RRawRandom, 2, 32),
        (RRawCell, 4, 32),
        (RTag, 4, 32),
        (RNode, 3, 64),
        (RCommit, 1, 32),
        (RecStart, 3, 32),
        (RecChain, 4, 32),
        (RecDigest, 2, 80),
        (RecCompress, 2, 67 * 32),
        (RecSeed, 2, 32),
        (RecRoot, 2, 64),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (d, arity, len) in families {
        let (ns, other) = if (d as u8) < 16 { (c, r) } else { (r, c) };
        let ix = vec![0; arity];
        let x = vec![0; len];
        assert!(seen.insert(ns.hash(d, &ix, &x).unwrap()));
        assert!(other.hash(d, &ix, &x).is_err());
    }
}
