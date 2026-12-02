//! Immutable per-leaf authenticated blocks; the manifest digest is provisioned out of band.
use crate::{Parameters, h, wire::*};
use schbs_core::{
    Hash, Result,
    domains::{Domain, Namespace},
    field::{F256, Field, dot, weights},
    hash::{OsRandom, Secret32, cleanse, equal, sha256},
    lms::{self, DealerLeaf, Ots, PublicKey, Tree},
    params::Profile,
};
use std::{
    fs::{DirBuilder, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
const MAGIC: &[u8; 8] = b"SCHR2M01";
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
fn gate_size(p: Parameters) -> usize {
    32 * (1 + 2 * p.n as usize)
}
fn data_size(p: Parameters) -> usize {
    32 * ((p.n - p.r + 1) as usize + p.cells() * (p.n - p.t + 1) as usize + p.native.ots().p())
}
pub(crate) struct GateBlock {
    pub commit: Hash,
    pub receipt: Vec<Hash>,
    pub tags: Vec<Hash>,
}
pub(crate) struct DataBlock {
    pub random: Vec<Hash>,
    pub cells: Vec<Hash>,
    pub ends: Vec<Hash>,
}
impl DataBlock {
    pub fn correction(&self, p: Parameters, i: u32, cell: Option<usize>) -> Hash {
        let k = if cell.is_some() { p.t } else { p.r } as u32;
        if i < k {
            return [0; 32];
        };
        let j = (i - k) as usize;
        match cell {
            None => self.random[j],
            Some(a) => self.cells[a * (p.n as u32 - k + 1) as usize + j],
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
    gate_index: Option<Hash>,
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
    /// `pin` must originate in trusted provisioning, NOT an untrusted repository.
    /// Optional compact view: both pins come from trusted provisioning.
    fn open_compact(path: &Path, pin: Hash, compact_pin: Hash) -> Result<Self> {
        let bytes = read_exact_file(&path.join("compact.bin"), 188)?;
        if !equal(&sha256(&[&bytes]), &compact_pin) {
            return Err("compact authentication");
        }
        let mut r = Reader::new(&bytes);
        if r.take(8)? != b"SCHR2V01" || !equal(&r.hash()?, &pin) || r.take(8)? != MAGIC {
            return Err("compact setup/version");
        }
        let sid = r.hash()?;
        let pk = PublicKey::parse(r.take(56)?)?;
        let mut small =
            || -> Result<u16> { u16::try_from(r.u32()?).map_err(|_| "parameter range") };
        let n = small()?;
        let t = small()?;
        let rr = small()?;
        let f = small()?;
        let p = Parameters {
            n,
            t,
            r: rr,
            f,
            native: pk.profile,
            receipt: Ots::from_code(r.u32()?)?,
        }
        .validate()?;
        let gate_index = Some(r.hash()?);
        r.finish()?;
        Ok(Self {
            path: path.to_owned(),
            p,
            ns: Namespace {
                native_id: pk.id,
                sid,
                profile: Profile::R2,
            },
            pin,
            key: pk,
            digests: Vec::new(),
            gate_index,
        })
    }
    fn parse(path: &Path, pin: Hash) -> Result<(Self, Vec<Hash>)> {
        let mut bytes = Vec::new();
        io(io(File::open(path.join("manifest.bin")))?
            .take(100_000)
            .read_to_end(&mut bytes))?;
        if !equal(&sha256(&[&bytes]), &pin) {
            return Err("manifest authentication");
        };
        let mut r = Reader::new(&bytes);
        if r.take(8)? != MAGIC {
            return Err("manifest version");
        };
        let sid = r.hash()?;
        let pk = PublicKey::parse(r.take(56)?)?;
        let mut small =
            || -> Result<u16> { u16::try_from(r.u32()?).map_err(|_| "parameter range") };
        let n = small()?;
        let t = small()?;
        let rr = small()?;
        let f = small()?;
        let p = Parameters {
            n,
            t,
            r: rr,
            f,
            native: pk.profile,
            receipt: Ots::from_code(r.u32()?)?,
        }
        .validate()?;
        let mut keys = Vec::with_capacity(p.cap() as usize);
        let mut digests = Vec::with_capacity(keys.capacity());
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
                    profile: Profile::R2,
                },
                pin,
                key: pk,
                digests,
                gate_index: None,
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
    pub(crate) fn gate(&self, q: u32) -> Result<GateBlock> {
        self.p.check(1, q)?;
        let b = read_exact_file(&block(&self.path, q, "gate"), gate_size(self.p))?;
        let d = sha256(&[&b]);
        if let Some(root) = &self.gate_index {
            schbs_core::role_index::verify(
                &self.path.join("gate-index.bin"),
                &self.pin,
                root,
                self.p.cap(),
                q,
                &d,
            )?;
        } else if !equal(&d, &self.digests[q as usize].0) {
            return Err("gate block authentication");
        };
        let mut r = Reader::new(&b);
        let v = GateBlock {
            commit: r.hash()?,
            receipt: read_hashes(&mut r, self.p.n as usize)?,
            tags: read_hashes(&mut r, self.p.n as usize)?,
        };
        r.finish()?;
        Ok(v)
    }
}
impl Repository {
    pub(crate) fn data(&self, q: u32) -> Result<DataBlock> {
        self.p.check(1, q)?;
        let b = read_exact_file(&block(&self.path, q, "data"), data_size(self.p))?;
        if !equal(&sha256(&[&b]), &self.digests[q as usize].1) {
            return Err("data block authentication");
        };
        let mut r = Reader::new(&b);
        let p = self.p;
        let v = DataBlock {
            random: read_hashes(&mut r, (p.n - p.r + 1) as usize)?,
            cells: read_hashes(&mut r, p.cells() * (p.n - p.t + 1) as usize)?,
            ends: read_hashes(&mut r, p.native.ots().p())?,
        };
        r.finish()?;
        Ok(v)
    }
}
/// Secret provisioning record. No Debug/Clone; cleanse on drop. Directory must be trusted, not restored/cloned.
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
            if r.take(8)? != b"SCHR2P01" {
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
fn matrix(n: u16, k: u16) -> Result<Vec<Vec<F256>>> {
    let xs: Vec<_> = (0..k).map(|i| F256::from_u64(i as u64)).collect();
    (k..=n)
        .map(|i| weights(&xs, F256::from_u64(i as u64)))
        .collect()
}
struct Raw(Vec<F256>);
impl Drop for Raw {
    fn drop(&mut self) {
        for x in &mut self.0 {
            unsafe {
                cleanse(std::slice::from_raw_parts_mut(
                    (x as *mut F256).cast::<u8>(),
                    std::mem::size_of::<F256>(),
                ))
            }
        }
    }
}
// All arguments explicitly identify the sharing and its public interpolation plan.
#[allow(clippy::too_many_arguments)]
fn corrections(
    ns: &Namespace,
    q: u32,
    cell: Option<(u32, u32)>,
    secret: &Hash,
    seeds: &[Secret32],
    mat: &[Vec<F256>],
    k: u16,
    out: &mut Vec<u8>,
    mut tags: Option<&mut [Vec<Hash>]>,
) -> Result<()> {
    let mut raw = Raw(Vec::with_capacity(seeds.len() + 1));
    raw.0.push(F256::from_bytes(*secret));
    for (j, s) in seeds.iter().enumerate() {
        let i = j as u32 + 1;
        let mut x = match cell {
            None => h(ns, Domain::RSeedRandom, &[i, q], s.bytes()),
            Some((j, l)) => h(ns, Domain::RSeedCell, &[i, q, j, l], s.bytes()),
        };
        let mut v = match cell {
            None => h(ns, Domain::RRawRandom, &[i, q], &x),
            Some((j, l)) => h(ns, Domain::RRawCell, &[i, q, j, l], &x),
        };
        if let (Some((chain, pos)), Some(arrays)) = (cell, tags.as_deref_mut()) {
            arrays[j].push(h(ns, Domain::RTag, &[i, q, chain, pos], &x));
        }
        raw.0.push(F256::from_bytes(v));
        cleanse(&mut x);
        cleanse(&mut v);
    }
    for (j, w) in mat.iter().enumerate() {
        out.extend_from_slice(
            &dot(w, &raw.0[..k as usize])?
                .add(raw.0[k as usize + j])
                .to_bytes(),
        )
    }
    Ok(())
}
fn leaf(
    p: Parameters,
    ns: &Namespace,
    q: u32,
    seeds: &[Secret32],
    rm: &[Vec<F256>],
    tm: &[Vec<F256>],
    path: &Path,
) -> Result<(Hash, Hash, Hash)> {
    let mut rng = OsRandom::new().map_err(|_| "randomness")?;
    let native = DealerLeaf::generate(&ns.native_id, q, p.native.ots(), &mut rng)
        .map_err(|_| "native randomness")?;
    let random = Secret32::random(&mut rng).map_err(|_| "randomness")?;
    let mut data = Vec::with_capacity(data_size(p));
    corrections(ns, q, None, random.bytes(), seeds, rm, p.r, &mut data, None)?;
    let mut tags: Vec<_> = (0..p.n).map(|_| Vec::with_capacity(p.cells())).collect();
    for j in 0..p.native.ots().p() {
        for l in 0..p.native.ots().b() {
            corrections(
                ns,
                q,
                Some((j as u32, l as u32)),
                native.cell(j, l)?,
                seeds,
                tm,
                p.t,
                &mut data,
                Some(&mut tags),
            )?
        }
    }
    let ends = native.endpoints();
    hashes(&mut data, &ends);
    let key = lms::compress(&ns.native_id, q, p.native.ots(), &ends)?;
    let mut gate = Vec::with_capacity(gate_size(p));
    gate.extend_from_slice(&h(ns, Domain::RCommit, &[q], random.bytes()));
    for (i, s) in seeds.iter().enumerate() {
        gate.extend_from_slice(&crate::protocol::receipt_root(
            ns,
            p.receipt,
            i as u32 + 1,
            q,
            s.bytes(),
        ))
    }
    for (i, ts) in tags.into_iter().enumerate() {
        gate.extend_from_slice(&crate::protocol::root_from_tags(ns, i as u32 + 1, q, &ts));
    }
    let gd = sha256(&[&gate]);
    let dd = sha256(&[&data]);
    write_new(&block(path, q, "gate"), &gate, 0o644)?;
    write_new(&block(path, q, "data"), &data, 0o644)?;
    Ok((key, gd, dd))
}
/// Create a new experiment/deployment directory. Never resume interrupted setup or reprovision an old seed.
/// Separate public and private directories at transfer; private directories are mode 0700.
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
        profile: Profile::R2,
    };
    let seeds: Vec<_> = (0..p.n)
        .map(|_| Secret32::random(&mut rng).map_err(|_| "randomness"))
        .collect::<Result<_>>()?;
    let rm = matrix(p.n, p.r)?;
    let tm = matrix(p.n, p.t)?;
    let mut records = vec![([0; 32], [0; 32], [0; 32]); p.cap() as usize];
    let chunk = records.len().div_ceil(workers);
    std::thread::scope(|scope| -> Result<()> {
        let mut jobs = Vec::new();
        for (k, rows) in records.chunks_mut(chunk).enumerate() {
            let (ns, seeds, rm, tm, public) = (&ns, &seeds, &rm, &tm, &public);
            jobs.push(scope.spawn(move || -> Result<()> {
                for (j, row) in rows.iter_mut().enumerate() {
                    *row = leaf(p, ns, (k * chunk + j) as u32, seeds, rm, tm, public)?;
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
    for x in [p.n, p.t, p.r, p.f] {
        put(&mut manifest, x as u32)
    }
    put(&mut manifest, p.receipt.code());
    let header = manifest.clone();
    let gate_digests: Vec<_> = records.iter().map(|x| x.1).collect();
    for (k, g, d) in records {
        hashes(&mut manifest, &[k, g, d])
    }
    let pin = sha256(&[&manifest]);
    let mut compact = Vec::new();
    compact.extend_from_slice(b"SCHR2V01");
    compact.extend_from_slice(&pin);
    compact.extend_from_slice(&header);
    let index = schbs_core::role_index::build(&pin, &gate_digests)?;
    compact.extend_from_slice(&index[1]);
    write_new(&public.join("gate-index.bin"), index.as_flattened(), 0o644)?;
    let compact_pin = sha256(&[&compact]);
    write_new(&public.join("compact.bin"), &compact, 0o644)?;

    for (j, s) in seeds.iter().enumerate() {
        let i = j as u32 + 1;
        let dir = private.join(i.to_string());
        new_dir(&dir, 0o700)?;
        let mut b = Vec::with_capacity(76);
        b.extend_from_slice(b"SCHR2P01");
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
