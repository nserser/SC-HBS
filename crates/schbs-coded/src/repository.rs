//! Immutable authenticated leaf blocks, versioned separately from R2.
use crate::{
    linear::{Arithmetic, BatchPlan, DirectionPlan, Plan},
    wire::*,
    *,
};
use schbs_core::{
    bch,
    encoding::{embed, pack9, unpack9},
    field::weights,
    hash::{OsRandom, Secret32, equal, sha256},
    lms::{self, DealerLeaf, PublicKey, Tree},
};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
const MAGIC: &[u8; 8] = b"SCHCDM01";
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| "repository I/O")
}
fn new_dir(p: &Path, mode: u32) -> Result<()> {
    io(DirBuilder::new().mode(mode).create(p))
}
fn write_new(p: &Path, b: &[u8], mode: u32) -> Result<()> {
    let mut f = io(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(p))?;
    io(f.write_all(b))?;
    io(f.sync_all())
}
fn sync_dir(p: &Path) -> Result<()> {
    io(io(File::open(p))?.sync_all())
}
fn block(p: &Path, q: u32, kind: &str) -> PathBuf {
    p.join(format!("{q:08}.{kind}"))
}
fn data_size(p: Parameters) -> usize {
    (p.fields() * 9).div_ceil(8) + 32 * p.native.ots().p()
}
pub(crate) struct DataBlock {
    pub corrections: Vec<F9>,
    pub ends: Vec<Hash>,
}
impl DataBlock {
    fn start(p: Parameters, j: usize) -> usize {
        j * p.a() * (490 + p.native.ots().b() as usize * 29)
    }
    pub fn mask(&self, p: Parameters, i: u32, j: usize, k: usize) -> F9 {
        if i < p.t as u32 {
            F9::ZERO
        } else {
            self.corrections[Self::start(p, j) + k * p.a() + (i - p.t as u32) as usize]
        }
    }
    pub fn data(&self, p: Parameters, i: u32, j: usize, ell: u8, c: usize) -> F9 {
        if i < p.t as u32 {
            F9::ZERO
        } else {
            self.corrections[Self::start(p, j)
                + (490 + ell as usize * 29 + c) * p.a()
                + (i - p.t as u32) as usize]
        }
    }
}
/// Authenticated metadata and leaf-digest index, without native tree construction.
/// The cold flat-manifest read remains O(L); resident requests do not repeat it.
pub struct TrusteeView {
    path: PathBuf,
    p: Parameters,
    ns: Namespace,
    pin: Hash,
    key: PublicKey,
    digests: Vec<(Hash, Hash)>,
}
/// Full public-combiner view. Only this type can produce native paths.
pub struct Repository {
    view: TrusteeView,
    tree: Tree,
}
impl std::ops::Deref for Repository {
    type Target = TrusteeView;
    fn deref(&self) -> &TrusteeView {
        &self.view
    }
}
impl Repository {
    pub fn open(path: &Path, pin: Hash) -> Result<Self> {
        let (view, keys) = TrusteeView::parse(path, pin)?;
        let tree = Tree::from_keys(view.key.id, view.p.native, &keys)?;
        if tree.key != view.key {
            return Err("native root mismatch");
        }
        Ok(Self { view, tree })
    }
    pub(crate) fn path(&self, q: u32) -> Result<Vec<Hash>> {
        self.tree.path(q)
    }
}
impl TrusteeView {
    pub fn open(path: &Path, pin: Hash) -> Result<Self> {
        Self::parse(path, pin).map(|(view, _)| view)
    }
    /// Optional compact view: both pins come from trusted provisioning.
    fn open_compact(path: &Path, pin: Hash, compact_pin: Hash) -> Result<Self> {
        let bytes = read_exact_file(&path.join("compact.bin"), 148)?;
        if !equal(&sha256(&[&bytes]), &compact_pin) {
            return Err("compact authentication");
        }
        let mut r = Reader::new(&bytes);
        if r.take(8)? != b"SCHCDV01" || !equal(&r.hash()?, &pin) || r.take(8)? != MAGIC {
            return Err("compact setup/version");
        }
        let sid = r.hash()?;
        let pk = PublicKey::parse(r.take(56)?)?;
        let mut small = || u16::try_from(r.u32()?).map_err(|_| "parameter range");
        let p = Parameters {
            n: small()?,
            t: small()?,
            f: small()?,
            native: pk.profile,
        }
        .validate()?;
        r.finish()?;
        Ok(Self {
            path: path.to_owned(),
            p,
            ns: Namespace {
                native_id: pk.id,
                sid,
                profile: Profile::Coded,
            },
            pin,
            key: pk,
            digests: Vec::new(),
        })
    }
    fn parse(path: &Path, pin: Hash) -> Result<(Self, Vec<Hash>)> {
        let mut b = Vec::new();
        io(io(File::open(path.join("manifest.bin")))?
            .take(100_000)
            .read_to_end(&mut b))?;
        if !equal(&sha256(&[&b]), &pin) {
            return Err("manifest authentication");
        };
        let mut r = Reader::new(&b);
        if r.take(8)? != MAGIC {
            return Err("manifest version");
        };
        let sid = r.hash()?;
        let pk = PublicKey::parse(r.take(56)?)?;
        let mut small = || u16::try_from(r.u32()?).map_err(|_| "parameter range");
        let p = Parameters {
            n: small()?,
            t: small()?,
            f: small()?,
            native: pk.profile,
        }
        .validate()?;
        let mut keys = Vec::new();
        let mut digests = Vec::new();
        for _ in 0..p.cap() {
            keys.push(r.hash()?);
            digests.push((r.hash()?, r.hash()?));
        }
        r.finish()?;
        Ok((
            Self {
                path: path.to_owned(),
                p,
                ns: Namespace {
                    native_id: pk.id,
                    sid,
                    profile: Profile::Coded,
                },
                pin,
                key: pk,
                digests,
            },
            keys,
        ))
    }
    pub fn parameters(&self) -> Parameters {
        self.p
    }
    pub fn public_key(&self) -> &PublicKey {
        &self.key
    }
    pub fn pin(&self) -> Hash {
        self.pin
    }
    pub fn namespace(&self) -> &Namespace {
        &self.ns
    }
}
impl Repository {
    pub(crate) fn roots(&self, q: u32) -> Result<Vec<Hash>> {
        self.p.check(1, q)?;
        let b = read_exact_file(&block(&self.path, q, "roots"), 32 * self.p.n as usize)?;
        if !equal(&sha256(&[&b]), &self.digests[q as usize].0) {
            return Err("root block authentication");
        };
        let mut r = Reader::new(&b);
        let v = read_hashes(&mut r, self.p.n as usize)?;
        r.finish()?;
        Ok(v)
    }
    pub(crate) fn data(&self, q: u32) -> Result<DataBlock> {
        self.p.check(1, q)?;
        let b = read_exact_file(&block(&self.path, q, "data"), data_size(self.p))?;
        if !equal(&sha256(&[&b]), &self.digests[q as usize].1) {
            return Err("data block authentication");
        };
        let mut r = Reader::new(&b);
        let corrections = unpack9(r.take((self.p.fields() * 9).div_ceil(8))?, self.p.fields())?;
        let ends = read_hashes(&mut r, self.p.native.ots().p())?;
        r.finish()?;
        Ok(DataBlock { corrections, ends })
    }
}
pub struct Provision {
    pub(crate) i: u32,
    pub(crate) pin: Hash,
    pub(crate) seed: Hash,
    pub(crate) state: PathBuf,
}
impl Drop for Provision {
    fn drop(&mut self) {
        cleanse(&mut self.seed)
    }
}
impl Provision {
    pub fn open(dir: &Path) -> Result<Self> {
        let mut b = read_exact_file(&dir.join("seed.bin"), 76)?;
        let result = (|| {
            let mut r = Reader::new(&b);
            if r.take(8)? != b"SCHCDP01" {
                return Err("provision version");
            };
            let i = r.u32()?;
            let pin = r.hash()?;
            let seed = r.hash()?;
            r.finish()?;
            Ok(Self {
                i,
                pin,
                seed,
                state: dir.join("state.db"),
            })
        })();
        cleanse(&mut b);
        result
    }
    pub fn pin(&self) -> Hash {
        self.pin
    }
    pub fn compact_view(&self, public: &Path) -> Result<TrusteeView> {
        let local = self.state.parent().ok_or("provision directory")?;
        let bytes = read_exact_file(&local.join("compact.pin"), 32)?;
        TrusteeView::open_compact(
            public,
            self.pin,
            bytes.try_into().map_err(|_| "compact pin")?,
        )
    }
    pub fn identity(&self) -> u32 {
        self.i
    }
}
struct Plans {
    mask: Plan,
    data: Plan,
    direction: Plan,
    batch: Option<(BatchPlan, BatchPlan, DirectionPlan)>,
}
impl Plans {
    fn new(p: Parameters) -> Result<Self> {
        let factor = match std::env::var("SCHBS_DEALER_DIRECTION").as_deref() {
            Ok("direct") | Err(std::env::VarError::NotPresent) => false,
            Ok("factor") => true,
            _ => return Err("invalid dealer direction"),
        };
        Self::with_arithmetic(p, Arithmetic::selected(), factor)
    }
    fn with_arithmetic(p: Parameters, arithmetic: Arithmetic, factor: bool) -> Result<Self> {
        if factor && arithmetic == Arithmetic::Reference {
            return Err("factor requires batched arithmetic");
        }
        let xs: Vec<_> = (1..p.t as u32).map(alpha).collect();
        let mut ys = vec![F9::ZERO];
        ys.extend_from_slice(&xs);
        let mask = (p.t as u32..=p.n as u32)
            .map(|i| weights(&xs, alpha(i)))
            .collect::<Result<Vec<_>>>()?;
        let data = (p.t as u32..=p.n as u32)
            .map(|i| weights(&ys, alpha(i)))
            .collect::<Result<Vec<_>>>()?;
        let g = bch::directions();
        let direction: Vec<Vec<_>> = (0..29).map(|c| g.iter().map(|x| x[c]).collect()).collect();
        let batch = if arithmetic == Arithmetic::Reference {
            None
        } else {
            Some((
                BatchPlan::new(&mask, arithmetic),
                BatchPlan::new(&data, arithmetic),
                DirectionPlan::new(&direction, arithmetic, factor),
            ))
        };
        Ok(Self {
            batch,
            mask: Plan::new(&mask),
            data: Plan::new(&data),
            direction: Plan::new(&direction),
        })
    }
}
struct Fields(Vec<F9>);
impl Fields {
    fn new(n: usize) -> Self {
        Self(vec![F9::ZERO; n])
    }
}
impl Drop for Fields {
    fn drop(&mut self) {
        wipe_fields(&mut self.0)
    }
}
struct Tuples(Vec<[u8; 256]>);
impl Drop for Tuples {
    fn drop(&mut self) {
        for x in &mut self.0 {
            cleanse(x)
        }
    }
}
// Optional diagnostic timings. No clock reads on the normal path.
struct ProfileTimes {
    enabled: bool,
    t: Option<std::time::Instant>,
    ns: [u128; 11],
}
impl ProfileTimes {
    fn new() -> Self {
        let enabled = std::env::var_os("SCHBS_DEALER_PROFILE").is_some();
        Self {
            enabled,
            t: enabled.then(std::time::Instant::now),
            ns: [0; 11],
        }
    }
    fn mark(&mut self, phase: usize) {
        if let Some(t) = self.t {
            let now = std::time::Instant::now();
            self.ns[phase] += now.duration_since(t).as_nanos();
            self.t = Some(now);
        }
    }
    fn emit(&self, q: u32) {
        if self.enabled {
            eprintln!(
                "dealer-profile,{q},{}",
                self.ns
                    .iter()
                    .map(u128::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            );
        }
    }
}
fn leaf(
    p: Parameters,
    ns: &Namespace,
    q: u32,
    seeds: &[Secret32],
    plans: &Plans,
    path: &Path,
) -> Result<(Hash, Hash, Hash)> {
    let mut prof = ProfileTimes::new();
    let mut rng = OsRandom::new().map_err(|_| "randomness")?;
    let native = DealerLeaf::generate(&ns.native_id, q, p.native.ots(), &mut rng)
        .map_err(|_| "native randomness")?;
    prof.mark(0);
    leaf_with_native(p, ns, q, seeds, plans, path, &native, prof)
}
#[allow(clippy::too_many_arguments)]
fn leaf_with_native(
    p: Parameters,
    ns: &Namespace,
    q: u32,
    seeds: &[Secret32],
    plans: &Plans,
    path: &Path,
    native: &DealerLeaf,
    mut prof: ProfileTimes,
) -> Result<(Hash, Hash, Hash)> {
    let n = p.n as usize;
    let t = p.t as usize;
    let a = p.a();
    let w = p.native.ots().w();
    let bmax = p.native.ots().b();
    let mut roots = Vec::new();
    let labels: Vec<_> = seeds
        .iter()
        .enumerate()
        .map(|(i, s)| Labels::new(ns, i as u32 + 1, q, s.bytes(), p.u(), true))
        .collect();
    prof.mark(1);
    for (i, l) in labels.iter().enumerate() {
        let mut tags = Vec::with_capacity(64 * p.u());
        for (b, k) in l.base.iter().enumerate() {
            let mut k1 = xor(k, &l.delta);
            hashes(
                &mut tags,
                &[
                    h(ns, Domain::CTag, &[i as u32 + 1, q, b as u32, 0], k),
                    h(ns, Domain::CTag, &[i as u32 + 1, q, b as u32, 1], &k1),
                ],
            );
            cleanse(&mut k1);
        }
        roots.extend_from_slice(&h(ns, Domain::CRoot, &[i as u32 + 1, q], &tags));
    }
    prof.mark(2);
    let mut corrections = Vec::with_capacity(p.fields());
    let mut raw0 = Fields::new(n * 490);
    let mut dif = Fields::new(n);
    let mut out = Fields::new(a);
    let mut offsets = Fields::new(n * 29);
    let mut input = Fields::new(t);
    let mut raw = Fields::new(n);
    let mut tuples = Tuples(vec![[0; 256]; n]);
    let mut mask_addr: Vec<_> = (1..=p.n as u32)
        .map(|i| RawAddress::new(ns, Domain::CMask, i, q, 0))
        .collect();
    let mut data_addr: Vec<_> = (1..=p.n as u32)
        .map(|i| RawAddress::new(ns, Domain::CData, i, q, 0))
        .collect();
    // Row-major input/output arrays indexed by public coefficient and independent sample.
    let mut mask_in = Fields::new(if plans.batch.is_some() { n * 490 } else { 0 });
    let mut mask_out = Fields::new(if plans.batch.is_some() { a * 490 } else { 0 });
    let mut dir_in = Fields::new(if plans.batch.is_some() { 490 * n } else { 0 });
    let mut dir_out = Fields::new(if plans.batch.is_some() { 29 * n } else { 0 });
    let mut data_in = Fields::new(if plans.batch.is_some() {
        (n + 1) * 29
    } else {
        0
    });
    let mut data_out = Fields::new(if plans.batch.is_some() { a * 29 } else { 0 });
    prof.mark(3);
    for j in 0..p.native.ots().p() {
        for a in mask_addr.iter_mut().chain(data_addr.iter_mut()) {
            a.set_chain(j as u32);
        }
        for k in 0..490 {
            for i in 0..n {
                let l = &labels[i];
                let u0 = mask_addr[i].raw(k as u32, 0, &l.code[k]);
                let mut l1 = xor(&l.code[k], &l.delta);
                let u1 = mask_addr[i].raw(k as u32, 1, &l1);
                cleanse(&mut l1);
                raw0.0[i * 490 + k] = u0;
                dif.0[i] = u0.add(u1);
                if plans.batch.is_some() {
                    mask_in.0[i * 490 + k] = dif.0[i];
                    dir_in.0[k * n + i] = u0;
                }
            }
            prof.mark(4);
            if plans.batch.is_none() {
                plans.mask.apply(&dif.0[..t - 1], &mut out.0);
                for l in 0..a {
                    corrections.push(out.0[l].add(dif.0[t - 1 + l]));
                }
            }
            prof.mark(5);
        }
        if let Some((mask, _, _)) = &plans.batch {
            mask.apply(&mask_in.0[..(t - 1) * 490], 490, &mut mask_out.0);
            for k in 0..490 {
                for l in 0..a {
                    corrections.push(mask_out.0[l * 490 + k].add(mask_in.0[(t - 1 + l) * 490 + k]));
                }
            }
        }
        prof.mark(5);
        if let Some((_, _, dir)) = &plans.batch {
            dir.apply(&dir_in.0, n, &mut dir_out.0);
            for i in 0..n {
                for c in 0..29 {
                    offsets.0[i * 29 + c] = dir_out.0[c * n + i].mul(alpha(i as u32 + 1));
                }
            }
        } else {
            for i in 0..n {
                plans.direction.apply(
                    &raw0.0[i * 490..(i + 1) * 490],
                    &mut offsets.0[i * 29..(i + 1) * 29],
                );
                for c in 0..29 {
                    offsets.0[i * 29 + c] = offsets.0[i * 29 + c].mul(alpha(i as u32 + 1));
                }
            }
        }
        prof.mark(6);
        for ell in 0..bmax {
            for (i, l) in labels.iter().enumerate() {
                for k in 0..w {
                    let bit = (ell >> (w - 1 - k)) & 1;
                    let mask = 0u8.wrapping_sub(bit);
                    for z in 0..32 {
                        tuples.0[i][32 * k + z] = l.base[j * w + k][z] ^ (mask & l.delta[z]);
                    }
                }
            }
            let z = embed(native.cell(j, ell)?);
            prof.mark(7);
            for (c, zc) in z.into_iter().enumerate() {
                input.0[0] = zc;
                if plans.batch.is_some() {
                    data_in.0[c] = zc;
                }
                for i in 0..n {
                    raw.0[i] = data_addr[i]
                        .raw(ell as u32, c as u32, &tuples.0[i][..32 * w])
                        .add(offsets.0[i * 29 + c]);
                    if i < t - 1 {
                        input.0[i + 1] = raw.0[i];
                    }
                    if plans.batch.is_some() {
                        data_in.0[(i + 1) * 29 + c] = raw.0[i];
                    }
                }
                prof.mark(8);
                if plans.batch.is_none() {
                    plans.data.apply(&input.0, &mut out.0);
                    for l in 0..a {
                        corrections.push(out.0[l].add(raw.0[t - 1 + l]));
                    }
                }
                prof.mark(9);
            }
            if let Some((_, data, _)) = &plans.batch {
                data.apply(&data_in.0[..t * 29], 29, &mut data_out.0);
                for c in 0..29 {
                    for l in 0..a {
                        corrections.push(data_out.0[l * 29 + c].add(data_in.0[(t + l) * 29 + c]));
                    }
                }
            }
            prof.mark(9);
        }
    }
    assert_eq!(corrections.len(), p.fields());
    let mut data = pack9(&corrections);
    let ends = native.endpoints();
    hashes(&mut data, &ends);
    let key = lms::compress(&ns.native_id, q, p.native.ots(), &ends)?;
    let gd = sha256(&[&roots]);
    let dd = sha256(&[&data]);
    write_new(&block(path, q, "roots"), &roots, 0o644)?;
    write_new(&block(path, q, "data"), &data, 0o644)?;
    prof.mark(10);
    prof.emit(q);
    Ok((key, gd, dd))
}
/// New directory only. Each worker retains at most one leaf's private material. No resume.
pub fn dealer(root: &Path, p: Parameters, workers: usize) -> Result<Hash> {
    let p = p.validate()?;
    if !(1..=16).contains(&workers) {
        return Err("worker limit");
    };
    new_dir(root, 0o700)?;
    let public = root.join("public");
    let private = root.join("private");
    new_dir(&public, 0o755)?;
    new_dir(&private, 0o700)?;
    let mut rng = OsRandom::new().map_err(|_| "randomness")?;
    let mut id = [0; 16];
    let mut sid = [0; 32];
    rng.fill(&mut id).map_err(|_| "randomness")?;
    rng.fill(&mut sid).map_err(|_| "randomness")?;
    let ns = Namespace {
        native_id: id,
        sid,
        profile: Profile::Coded,
    };
    let seeds: Vec<_> = (0..p.n)
        .map(|_| Secret32::random(&mut rng).map_err(|_| "randomness"))
        .collect::<Result<_>>()?;
    let plans = Plans::new(p)?;
    let mut records = vec![([0; 32], [0; 32], [0; 32]); p.cap() as usize];
    let chunk = records.len().div_ceil(workers);
    std::thread::scope(|scope| -> Result<()> {
        let mut jobs = Vec::new();
        for (k, rows) in records.chunks_mut(chunk).enumerate() {
            let (ns, seeds, plans, public) = (&ns, &seeds, &plans, &public);
            jobs.push(scope.spawn(move || -> Result<()> {
                for (j, row) in rows.iter_mut().enumerate() {
                    *row = leaf(p, ns, (k * chunk + j) as u32, seeds, plans, public)?;
                }
                Ok(())
            }));
        }
        for job in jobs {
            job.join().map_err(|_| "dealer worker panic")??;
        }
        Ok(())
    })?;
    let keys: Vec<_> = records.iter().map(|x| x.0).collect();
    let tree = Tree::from_keys(id, p.native, &keys)?;
    let mut manifest = Vec::new();
    manifest.extend_from_slice(MAGIC);
    manifest.extend_from_slice(&sid);
    manifest.extend_from_slice(&tree.key.encode());
    for x in [p.n, p.t, p.f] {
        put(&mut manifest, x as u32)
    }
    let header = manifest.clone();
    for (k, g, d) in records {
        hashes(&mut manifest, &[k, g, d]);
    }
    let pin = sha256(&[&manifest]);
    let mut compact = Vec::new();
    compact.extend_from_slice(b"SCHCDV01");
    compact.extend_from_slice(&pin);
    compact.extend_from_slice(&header);
    let compact_pin = sha256(&[&compact]);
    write_new(&public.join("compact.bin"), &compact, 0o644)?;

    for (j, s) in seeds.iter().enumerate() {
        let i = j as u32 + 1;
        let dir = private.join(i.to_string());
        new_dir(&dir, 0o700)?;
        let mut b = Vec::with_capacity(76);
        b.extend_from_slice(b"SCHCDP01");
        put(&mut b, i);
        b.extend_from_slice(&pin);
        b.extend_from_slice(s.bytes());
        let result = write_new(&dir.join("seed.bin"), &b, 0o600);
        cleanse(&mut b);
        result?;
        write_new(&dir.join("compact.pin"), &compact_pin, 0o600)?;
        crate::state::initialize(&dir.join("state.db"), &pin, i)?;
        sync_dir(&dir)?;
    }
    sync_dir(&private)?;
    write_new(&public.join("native.pk"), &tree.key.encode(), 0o644)?;
    write_new(&public.join("manifest.bin"), &manifest, 0o644)?;
    sync_dir(&public)?;
    sync_dir(root)?;
    Ok(pin)
}

#[cfg(test)]
mod reference_profile_test {
    use super::*;
    use crate::{Trustee, combine, protocol::combine_with_workers};
    use schbs_core::lms::Ots;
    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn same_secret_leaf_bytes_all_arithmetic_modes() {
        let mut rng = OsRandom::new().unwrap();
        let mut nonce = [0u8; 8];
        rng.fill(&mut nonce).unwrap();
        let tmp = Tmp(std::env::temp_dir().join(format!(
            "coded-dealer-equivalence-{}",
            schbs_core::encoding::hex(&nonce)
        )));
        new_dir(&tmp.0, 0o700).unwrap();
        for (idx, (n, t, f, ots)) in [
            (4, 3, 1, Ots::W1),
            (4, 3, 1, Ots::W2),
            (40, 30, 10, Ots::W4),
            (4, 3, 1, Ots::W8),
        ]
        .into_iter()
        .enumerate()
        {
            let p = Parameters {
                n,
                t,
                f,
                native: Lms::new(10, ots).unwrap(),
            }
            .validate()
            .unwrap();
            let ns = Namespace {
                native_id: [3; 16],
                sid: [4; 32],
                profile: Profile::Coded,
            };
            let q = 1023;
            let native = DealerLeaf::generate(&ns.native_id, q, ots, &mut rng).unwrap();
            let seeds: Vec<_> = (0..n)
                .map(|_| Secret32::random(&mut rng).unwrap())
                .collect();
            let dir = tmp.0.join(format!("{idx}-ref"));
            new_dir(&dir, 0o700).unwrap();
            let plans = Plans::with_arithmetic(p, Arithmetic::Reference, false).unwrap();
            let reference = leaf_with_native(
                p,
                &ns,
                q,
                &seeds,
                &plans,
                &dir,
                &native,
                ProfileTimes::new(),
            )
            .unwrap();
            for mode in [Arithmetic::Portable, Arithmetic::Avx2, Arithmetic::Gfni] {
                if !mode.available() {
                    continue;
                }
                for factor in [false, true] {
                    let test = tmp.0.join(format!("{idx}-{mode:?}-{factor}"));
                    new_dir(&test, 0o700).unwrap();
                    let plans = Plans::with_arithmetic(p, mode, factor).unwrap();
                    let got = leaf_with_native(
                        p,
                        &ns,
                        q,
                        &seeds,
                        &plans,
                        &test,
                        &native,
                        ProfileTimes::new(),
                    )
                    .unwrap();
                    assert_eq!(got, reference, "{mode:?} {factor}");
                    for ext in ["roots", "data"] {
                        assert_eq!(
                            std::fs::read(block(&test, q, ext)).unwrap(),
                            std::fs::read(block(&dir, q, ext)).unwrap(),
                            "{mode:?} {factor} {ext}"
                        );
                    }
                    std::fs::remove_dir_all(test).unwrap();
                }
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    /// A sparse in-memory test ONLY: complete native H10 tree, actual coded preprocessing for
    /// the last leaf at N=40/t=30. No manifest or deployable partial repository is emitted.
    /// This deliberately does NOT replace the full 1,024-leaf coded dealer benchmark.
    #[test]
    fn full_reference_parameters_last_leaf() {
        let p = Parameters {
            n: 40,
            t: 30,
            f: 10,
            native: Lms::new(10, Ots::W4).unwrap(),
        };
        let q = p.cap() - 1;
        let mut rng = OsRandom::new().unwrap();
        let mut sid = [0; 32];
        let mut id = [0; 16];
        rng.fill(&mut sid).unwrap();
        rng.fill(&mut id).unwrap();
        let ns = Namespace {
            native_id: id,
            sid,
            profile: Profile::Coded,
        };
        let tmp = Tmp(std::env::temp_dir().join(format!(
            "coded-reference-sparse-{}",
            schbs_core::encoding::hex(&sid[..8])
        )));
        new_dir(&tmp.0, 0o700).unwrap();
        let public = tmp.0.join("public");
        new_dir(&public, 0o700).unwrap();
        let seeds: Vec<_> = (0..p.n)
            .map(|_| Secret32::random(&mut rng).unwrap())
            .collect();
        let plan = Plans::new(p).unwrap();
        let mut keys = Vec::with_capacity(p.cap() as usize);
        for j in 0..q {
            let native = DealerLeaf::generate(&id, j, p.native.ots(), &mut rng).unwrap();
            keys.push(lms::compress(&id, j, p.native.ots(), &native.endpoints()).unwrap());
        }
        let (key, root, data) = leaf(p, &ns, q, &seeds, &plan, &public).unwrap();
        keys.push(key);
        let tree = Tree::from_keys(id, p.native, &keys).unwrap();
        let mut digests = vec![([0; 32], [0; 32]); p.cap() as usize];
        digests[q as usize] = (root, data);
        let repo = Repository {
            view: TrusteeView {
                path: public,
                p,
                ns,
                pin: sid,
                key: tree.key.clone(),
                digests,
            },
            tree,
        };
        assert!(repo.data(0).is_err());
        let msg = b"sparse reference-profile test only";
        let mut opens = Vec::new();
        for (i, seed) in seeds.iter().enumerate() {
            let i = i as u32 + 1;
            let dir = tmp.0.join(i.to_string());
            new_dir(&dir, 0o700).unwrap();
            let state = dir.join("state.db");
            crate::state::initialize(&state, &sid, i).unwrap();
            let t = Trustee::new(
                &repo,
                Provision {
                    i,
                    pin: sid,
                    seed: *seed.bytes(),
                    state,
                },
            )
            .unwrap();
            opens.push(t.sign(q, msg, true).unwrap());
        }
        let sig = combine(&repo, q, msg, &opens[10..], true).unwrap();
        assert_eq!(
            sig,
            combine_with_workers(&repo, q, msg, &opens[..30], false, 1).unwrap()
        );
        assert_eq!(sig.len(), 2508);
        assert_eq!(&sig[..4], &q.to_be_bytes());
        assert!(lms::verify(repo.public_key(), msg, &sig));
    }
}
