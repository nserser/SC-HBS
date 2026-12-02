use schbs_coded::{
    Opening, Parameters, Provision, Repository, Trustee, check_decode, combine, dealer,
};
use schbs_core::{
    hash::OsRandom,
    lms::{self, Lms, Ots},
};
use std::{
    fs,
    path::{Path, PathBuf},
};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut b = [0; 8];
        OsRandom::new().unwrap().fill(&mut b).unwrap();
        Self(std::env::temp_dir().join(format!(
            "coded-test-{}-{}",
            std::process::id(),
            u64::from_ne_bytes(b)
        )))
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn trustee<'a>(repo: &'a Repository, root: &Path, i: u32) -> Trustee<'a> {
    Trustee::new(
        repo,
        Provision::open(&root.join("private").join(i.to_string())).unwrap(),
    )
    .unwrap()
}
#[test]
fn full_protocol_adversarial() {
    let tmp = Tmp::new();
    let p = Parameters {
        n: 4,
        t: 3,
        f: 1,
        native: Lms::new(5, Ots::W4).unwrap(),
    };
    let pin = dealer(&tmp.0, p, 2).unwrap();
    let repo = Repository::open(&tmp.0.join("public"), pin).unwrap();
    let m = b"authorized message";
    let q = 0;
    let mut os: Vec<_> = (1..=4)
        .map(|i| trustee(&repo, &tmp.0, i).sign(q, m, true).unwrap())
        .collect();
    assert!(
        trustee(&repo, &tmp.0, 1)
            .sign(q, b"conflict", true)
            .is_err()
    );
    assert!(trustee(&repo, &tmp.0, 1).sign(q + 1, m, false).is_err());
    assert_eq!(
        os[0].encode(),
        trustee(&repo, &tmp.0, 1).sign(q, m, true).unwrap().encode()
    );
    let sig = combine(&repo, q, m, &os[..3], true).unwrap();
    assert_eq!(sig, combine(&repo, q, m, &os[1..], false).unwrap());
    assert_eq!(sig, combine(&repo, q, m, &os[..3], false).unwrap());
    assert!(lms::verify(repo.public_key(), m, &sig));
    assert!(!lms::verify(repo.public_key(), b"wrong", &sig));
    assert_eq!(&sig[8..40], &[0; 32]);
    assert!(combine(&repo, q, m, &os[..2], true).is_err());
    assert!(
        combine(
            &repo,
            q,
            m,
            &[os[0].clone(), os[1].clone(), os[0].clone()],
            true
        )
        .is_err()
    );
    assert!(combine(&repo, q, b"other", &os, true).is_err());
    assert!(check_decode(&repo, q, m, &os[0]).is_ok());
    let enc = os[0].encode();
    for ix in [8, 40, enc.len() - 1] {
        let mut b = enc.clone();
        b[ix] ^= 1;
        let bad = Opening::parse(&b, p, q).unwrap();
        assert!(check_decode(&repo, q, m, &bad).is_err());
        os[0] = bad.clone();
        assert!(combine(&repo, q, m, &os[..3], true).is_err());
        assert_eq!(sig, combine(&repo, q, m, &os, true).unwrap());
    }
    for n in 0..enc.len() {
        assert!(Opening::parse(&enc[..n], p, q).is_err())
    }
    let mut b = enc.clone();
    b.push(0);
    assert!(Opening::parse(&b, p, q).is_err());
    assert!(Opening::parse(&enc, p, q + 1).is_err());
    let mut b = enc.clone();
    b[..4].copy_from_slice(&0u32.to_be_bytes());
    assert!(Opening::parse(&b, p, q).is_err());
    // Mixed incomplete contexts cannot be accepted by the prescribed public interface.
    let a = trustee(&repo, &tmp.0, 1).sign(1, b"A", true).unwrap();
    let b = trustee(&repo, &tmp.0, 2).sign(1, b"B", true).unwrap();
    let c = trustee(&repo, &tmp.0, 3).sign(1, b"A", true).unwrap();
    assert!(combine(&repo, 1, b"A", &[a, b, c], true).is_err());
    assert!(trustee(&repo, &tmp.0, 1).sign(0, m, true).is_err());
    assert!(Repository::open(&tmp.0.join("public"), [0; 32]).is_err());
    for ext in ["data", "roots"] {
        let path = tmp.0.join("public").join(format!("00000000.{ext}"));
        let original = fs::read(&path).unwrap();
        let mut bad = original.clone();
        bad[0] ^= 1;
        fs::write(&path, &bad).unwrap();
        assert!(combine(&repo, q, m, &os[1..], true).is_err());
        fs::write(path, original).unwrap();
    }
    // Concurrent conflicting requests through independent provision handles.
    let (x, y) = std::thread::scope(|s| {
        let a = s.spawn(|| trustee(&repo, &tmp.0, 4).sign(2, b"A", true));
        let b = s.spawn(|| trustee(&repo, &tmp.0, 4).sign(2, b"B", true));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_ne!(x.is_ok(), y.is_ok());
    fs::remove_file(tmp.0.join("private/4/state.db")).unwrap();
    assert!(trustee(&repo, &tmp.0, 4).sign(3, m, true).is_err());
}
#[test]
fn malformed_opening_smoke() {
    let p = Parameters {
        n: 4,
        t: 3,
        f: 1,
        native: Lms::new(5, Ots::W4).unwrap(),
    };
    let mut x = 1u64;
    for i in 0..10000 {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        let n = if i % 10 == 0 {
            p.opening_len()
        } else {
            (x as usize) % 18000
        };
        let mut b = vec![0u8; n];
        for c in &mut b[..n.min(16)] {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
            *c = (x >> 32) as u8;
        }
        let _ = Opening::parse(&b, p, 0);
    }
}
#[test]
fn all_native_widths_and_cross_setup() {
    let mut prior = None;
    for w in [Ots::W1, Ots::W2, Ots::W8] {
        let tmp = Tmp::new();
        let p = Parameters {
            n: 2,
            t: 2,
            f: 0,
            native: Lms::new(5, w).unwrap(),
        };
        let pin = dealer(&tmp.0, p, 4).unwrap();
        let repo = Repository::open(&tmp.0.join("public"), pin).unwrap();
        let m = b"width-specific test";
        let os: Vec<_> = (1..=2)
            .map(|i| trustee(&repo, &tmp.0, i).sign(31, m, true).unwrap())
            .collect();
        let sig = combine(&repo, 31, m, &os, true).unwrap();
        assert_eq!(sig, combine(&repo, 31, m, &os, false).unwrap());
        assert_eq!(
            sig,
            schbs_coded::protocol::combine_with_workers(&repo, 31, m, &os, true, 1).unwrap()
        );
        assert!(lms::verify(repo.public_key(), m, &sig));
        if let Some(old) = prior.as_ref() {
            let old: &Tmp = old;
            assert!(
                Trustee::new(&repo, Provision::open(&old.0.join("private/1")).unwrap()).is_err()
            );
        }
        prior = Some(tmp);
    }
}
