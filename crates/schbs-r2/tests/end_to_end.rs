use schbs_core::{
    Hash,
    hash::OsRandom,
    lms::{self, Lms, Ots},
};
use schbs_r2::{
    Context, Opening, Parameters, Provision, Receipt, Repository, Trustee, VerifiedContext,
    combine, dealer, prepare,
    protocol::{check_decode, combine_direct, combine_verified, recover_randomizer},
};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Instant,
};
struct Tmp(PathBuf);
impl Tmp {
    fn new() -> Self {
        let mut b = [0; 8];
        OsRandom::new().unwrap().fill(&mut b).unwrap();
        Self(std::env::temp_dir().join(format!(
            "r2-test-{}-{}",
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
fn params(n: u16, t: u16, r: u16, f: u16, w: Ots, wr: Ots) -> Parameters {
    Parameters {
        n,
        t,
        r,
        f,
        native: Lms::new(5, w).unwrap(),
        receipt: wr,
    }
}
fn trustee<'a>(repo: &'a Repository, root: &Path, i: u32) -> Trustee<'a> {
    Trustee::new(
        repo,
        Provision::open(&root.join("private").join(i.to_string())).unwrap(),
    )
    .unwrap()
}
fn receipts(repo: &Repository, root: &Path, q: u32, m: &[u8], ids: &[u32]) -> Vec<Receipt> {
    ids.iter()
        .map(|&i| trustee(repo, root, i).sign1(q, m, true).unwrap())
        .collect()
}
fn refs<'a>(m: &'a [u8], rs: &'a [Receipt]) -> Vec<(&'a [u8], &'a Receipt)> {
    rs.iter().map(|x| (m, x)).collect()
}
fn open(tmp: &Tmp, p: Parameters) -> (Repository, Hash) {
    let pin = dealer(&tmp.0, p, 2).unwrap();
    (Repository::open(&tmp.0.join("public"), pin).unwrap(), pin)
}
#[test]
fn full_protocol_adversarial() {
    let tmp = Tmp::new();
    let p = params(4, 3, 3, 1, Ots::W4, Ots::W4);
    let (repo, pin) = open(&tmp, p);
    let m = b"authorized message";
    let q = 0;
    let rs = receipts(&repo, &tmp.0, q, m, &[1, 2, 3]);
    assert!(
        trustee(&repo, &tmp.0, 1)
            .sign1(q, b"conflict", true)
            .is_err()
    );
    assert!(trustee(&repo, &tmp.0, 4).sign1(q, m, false).is_err());
    let rr: Vec<_> = rs
        .iter()
        .map(|r| Receipt::parse(&r.encode(), p, q).unwrap())
        .collect();
    assert!(prepare(&repo, q, m, &refs(m, &rr[..2])).is_err());
    assert!(prepare(&repo, q, m, &[(m, &rr[0]), (m, &rr[0]), (m, &rr[1])]).is_err());
    assert!(prepare(&repo, q, b"other", &refs(m, &rr)).is_err());
    let c = prepare(&repo, q, m, &refs(m, &rr)).unwrap();
    let ctx = Context::parse(&c.encode(), p).unwrap();
    assert_eq!(ctx.encode(), c.encode());
    let mut bad = ctx.encode();
    let randpos = 16 + m.len();
    bad[randpos] ^= 1;
    let wrong = Context::parse(&bad, p).unwrap();
    assert!(trustee(&repo, &tmp.0, 4).sign2(&wrong, true).is_err());
    assert!(trustee(&repo, &tmp.0, 4).sign2(&ctx, false).is_err());
    let mut bad = ctx.encode();
    bad[16] ^= 1;
    assert!(
        trustee(&repo, &tmp.0, 4)
            .sign2(&Context::parse(&bad, p).unwrap(), true)
            .is_err()
    );
    let mut bad = ctx.encode();
    let certpos = randpos + 36;
    let len = rr[0].encode().len();
    let first = bad[certpos..certpos + len].to_vec();
    bad[certpos + len..certpos + 2 * len].copy_from_slice(&first);
    assert!(Context::parse(&bad, p).is_err());
    let mut openings: Vec<_> = [2, 3, 4, 1]
        .iter()
        .map(|&i| trustee(&repo, &tmp.0, i).sign2(&ctx, true).unwrap())
        .collect();
    assert!(trustee(&repo, &tmp.0, 4).sign2(&ctx, true).is_err());
    assert!(combine(&repo, &ctx, &openings[..2]).is_err());
    assert!(
        combine(
            &repo,
            &ctx,
            &[
                openings[0].clone(),
                openings[0].clone(),
                openings[1].clone()
            ]
        )
        .is_err()
    );
    let v = VerifiedContext::verify(&repo, &ctx).unwrap();
    let sig = combine_verified(&repo, &v, &openings[..3]).unwrap();
    assert!(lms::verify(repo.public_key(), m, &sig));
    assert!(!lms::verify(repo.public_key(), b"changed", &sig));
    assert_eq!(sig, combine_direct(&repo, &ctx, &openings[1..]).unwrap());
    let enc = openings[0].encode();
    let mut b = enc.clone();
    b[8] ^= 1;
    let corrupted = Opening::parse(&b, p, q).unwrap();
    assert!(check_decode(&repo, &ctx, &corrupted).is_err());
    openings[0] = corrupted;
    assert_eq!(sig, combine(&repo, &ctx, &openings).unwrap());
    let mut b = enc.clone();
    let last = b.len() - 1;
    b[last] ^= 1;
    assert!(check_decode(&repo, &ctx, &Opening::parse(&b, p, q).unwrap()).is_err());
    for n in 0..enc.len() {
        assert!(Opening::parse(&enc[..n], p, q).is_err())
    }
    let mut b = enc;
    b.push(0);
    assert!(Opening::parse(&b, p, q).is_err());
    let mut b = rr[0].encode();
    b[8] ^= 1;
    let r = Receipt::parse(&b, p, q).unwrap();
    assert!(schbs_r2::check_receipt(&repo, q, m, &r).is_err());
    assert!(schbs_r2::check_receipt(&repo, q + 1, m, &rr[0]).is_err());
    let mut b = rr[0].encode();
    b[7] ^= 1;
    assert!(Receipt::parse(&b, p, q).is_err());
    let mut b = ctx.encode();
    b.push(0);
    assert!(Context::parse(&b, p).is_err());
    assert!(Repository::open(&tmp.0.join("public"), [0; 32]).is_err());
    // Mixed first-round messages: exposure does not imply certification.
    let a = trustee(&repo, &tmp.0, 1).sign1(1, b"A", true).unwrap();
    let b = trustee(&repo, &tmp.0, 2).sign1(1, b"B", true).unwrap();
    let c = trustee(&repo, &tmp.0, 3).sign1(1, b"C", true).unwrap();
    let mixed = [
        (b"A".as_slice(), &a),
        (b"B".as_slice(), &b),
        (b"C".as_slice(), &c),
    ];
    assert!(recover_randomizer(&repo, 1, &mixed[..2]).is_err());
    assert!(recover_randomizer(&repo, 1, &mixed).is_ok());
    assert!(prepare(&repo, 1, b"A", &mixed).is_err());
    // Public-data tamper after verified context creation fails closed; cached gate bytes are immutable.
    let data = tmp.0.join("public/00000000.data");
    let orig = fs::read(&data).unwrap();
    let mut b = orig.clone();
    b[0] ^= 1;
    fs::write(&data, b).unwrap();
    assert!(combine_verified(&repo, &v, &openings).is_err());
    fs::write(&data, orig).unwrap();
    let gate = tmp.0.join("public/00000000.gate");
    let mut b = fs::read(&gate).unwrap();
    b[0] ^= 1;
    fs::write(&gate, b).unwrap();
    assert!(VerifiedContext::verify(&repo, &ctx).is_err());
    // A different pinned setup cannot accept this verified context/provision.
    let other = Tmp::new();
    let (other_repo, _) = open(&other, params(4, 3, 3, 1, Ots::W1, Ots::W1));
    assert!(combine_verified(&other_repo, &v, &openings).is_err());
    assert!(
        Trustee::new(
            &other_repo,
            Provision::open(&tmp.0.join("private/1")).unwrap()
        )
        .is_err()
    );
    assert_ne!(pin, other_repo.pin());
}
#[test]
fn concurrent_conflicting_authorization() {
    let tmp = Tmp::new();
    let (repo, _) = open(&tmp, params(4, 3, 3, 1, Ots::W1, Ots::W1));
    let a = trustee(&repo, &tmp.0, 1);
    let b = trustee(&repo, &tmp.0, 1);
    let (x, y) = std::thread::scope(|s| {
        let x = s.spawn(|| a.sign1(0, b"a", true));
        let y = s.spawn(|| b.sign1(0, b"b", true));
        (x.join().unwrap(), y.join().unwrap())
    });
    assert_ne!(x.is_ok(), y.is_ok());
    assert!(trustee(&repo, &tmp.0, 1).sign1(0, b"again", true).is_err());
    // State deletion is not recovery: no automatic recreation.
    fs::remove_file(tmp.0.join("private/1/state.db")).unwrap();
    assert!(trustee(&repo, &tmp.0, 1).sign1(1, b"next", true).is_err());
}
#[test]
fn width_and_distinct_threshold_profiles() {
    for (w, wr) in [(Ots::W1, Ots::W2), (Ots::W2, Ots::W1), (Ots::W8, Ots::W4)] {
        let tmp = Tmp::new();
        let p = params(5, 4, 3, 1, w, wr);
        let (repo, _) = open(&tmp, p);
        let m = b"width cross-check";
        let rs = receipts(&repo, &tmp.0, 0, m, &[1, 2, 3, 4]);
        let ctx = prepare(&repo, 0, m, &refs(m, &rs)).unwrap();
        let os: Vec<_> = [2, 3, 4, 5]
            .iter()
            .map(|&i| trustee(&repo, &tmp.0, i).sign2(&ctx, true).unwrap())
            .collect();
        let s = combine(&repo, &ctx, &os).unwrap();
        assert!(lms::verify(repo.public_key(), m, &s));
        assert_eq!(s.len(), p.native.sig_len())
    }
}
#[test]
fn reference_committee_h5() {
    let tmp = Tmp::new();
    let p = params(40, 30, 30, 10, Ots::W4, Ots::W4);
    let start = Instant::now();
    let (repo, _) = open(&tmp, p);
    let setup = start.elapsed();
    let m = b"forty trustees";
    let start = Instant::now();
    let ids: Vec<_> = (1..=30).collect();
    let rs = receipts(&repo, &tmp.0, 0, m, &ids);
    let first = start.elapsed();
    let start = Instant::now();
    let c = prepare(&repo, 0, m, &refs(m, &rs)).unwrap();
    let prep = start.elapsed();
    let start = Instant::now();
    let os: Vec<_> = (11..=40)
        .map(|i| trustee(&repo, &tmp.0, i).sign2(&c, true).unwrap())
        .collect();
    let second = start.elapsed();
    let start = Instant::now();
    let s = combine(&repo, &c, &os).unwrap();
    let cached = start.elapsed();
    let start = Instant::now();
    assert_eq!(s, combine_direct(&repo, &c, &os).unwrap());
    let direct = start.elapsed();
    assert!(lms::verify(repo.public_key(), m, &s));
    eprintln!(
        "H5 N40 t30: setup {setup:?}; 30 sign1 {first:?}; prepare {prep:?}; 30 sign2 {second:?}; cached {cached:?}; direct {direct:?}; context bytes {}; openings bytes {}",
        c.encode().len(),
        os.iter().map(|x| x.encode().len()).sum::<usize>()
    );
}

#[test]
fn mixed_receipts_with_r_greater_than_t() {
    let tmp = Tmp::new();
    let p = params(5, 3, 4, 0, Ots::W1, Ots::W8);
    let (repo, _) = open(&tmp, p);
    let m = b"authorized";
    let a = receipts(&repo, &tmp.0, 0, m, &[1, 2, 3]);
    let b = trustee(&repo, &tmp.0, 4)
        .sign1(0, b"different", true)
        .unwrap();
    let mut rs = refs(m, &a);
    assert!(prepare(&repo, 0, m, &rs).is_err());
    rs.push((b"different", &b));
    let c = prepare(&repo, 0, m, &rs).unwrap();
    let os: Vec<_> = [3, 4, 5]
        .iter()
        .map(|&i| trustee(&repo, &tmp.0, i).sign2(&c, true).unwrap())
        .collect();
    assert!(lms::verify(
        repo.public_key(),
        m,
        &combine(&repo, &c, &os).unwrap()
    ));
}
#[test]
fn bounded_parser_mutation_smoke() {
    // Deterministic parser-only mutation smoke test, not a coverage-guided fuzzing campaign.
    let p = params(40, 30, 30, 10, Ots::W4, Ots::W4);
    let mut x = 0x5ca1ab1eu64;
    for _ in 0..10000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let n = (x % 4096) as usize;
        let mut v = vec![0u8; n];
        for y in &mut v {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *y = x as u8;
        }
        let _ = Receipt::parse(&v, p, 0);
        let _ = Opening::parse(&v, p, 0);
        let _ = Context::parse(&v, p);
    }
}
