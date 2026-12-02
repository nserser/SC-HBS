//! File-backed, fresh-process experiment adapter. Original v0.4 cryptographic algorithms
//! remain available unchanged. Trusted local provisioning, no production approval or rollback defense.
use super::*;
use std::os::unix::fs::FileExt;
const MAGIC: &[u8; 8] = b"SCHBM05\0";
const MAX_MSG: usize = 1 << 20;
fn write(p: &Path, b: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(p)
        .map_err(|_| "create file")?;
    f.write_all(b)
        .and_then(|_| f.sync_all())
        .map_err(|_| "write file")
}
fn read(p: &Path, max: usize) -> Result<Vec<u8>> {
    let f = File::open(p).map_err(|_| "open file")?;
    let mut b = vec![];
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "read file")?;
    if b.len() > max {
        return Err("file limit");
    }
    Ok(b)
}
fn u32b(b: &[u8]) -> usize {
    u32::from_be_bytes(b.try_into().unwrap()) as usize
}
fn hashes(b: &[u8]) -> Result<Vec<Hash>> {
    if b.len() % 32 != 0 {
        return Err("hash words");
    }
    Ok(b.chunks_exact(32).map(|x| x.try_into().unwrap()).collect())
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn pin(s: &str) -> Result<Hash> {
    if s.len() != 64 || !s.bytes().all(|x| x.is_ascii_hexdigit()) {
        return Err("pin");
    }
    let mut x = ZERO;
    for (i, b) in x.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| "pin")?
    }
    Ok(x)
}
#[derive(Copy, Clone, PartialEq, Eq)]
enum Scheme {
    Hay = 1,
    HayDesignated = 2,
    Aspen = 3,
    Prawns = 4,
    Indexed = 5,
}
impl Scheme {
    fn parse(s: &str) -> Result<Self> {
        match s {
            "haystack" => Ok(Self::Hay),
            "haystack-designated" => Ok(Self::HayDesignated),
            "aspen" | "aspen-stream" => Ok(Self::Aspen),
            "prawns" => Ok(Self::Prawns),
            "prawns-indexed" => Ok(Self::Indexed),
            _ => Err("scheme"),
        }
    }
    fn from(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Self::Hay),
            2 => Ok(Self::HayDesignated),
            3 => Ok(Self::Aspen),
            4 => Ok(Self::Prawns),
            5 => Ok(Self::Indexed),
            _ => Err("scheme"),
        }
    }
    fn hay(self) -> bool {
        matches!(self, Self::Hay | Self::HayDesignated)
    }
}
struct Meta {
    c: Config,
    s: Scheme,
    key: lms::PublicKey,
    digests: Vec<Hash>,
    pin: Hash,
}
impl Meta {
    fn open(public: &Path, expected: Hash) -> Result<Self> {
        let b = read(&public.join("manifest.bin"), 100 + 32 * 1024)?;
        if b.len() < 77 || &b[..8] != MAGIC || !equal(&sha256(&[&b]), &expected) {
            return Err("manifest pin");
        }
        let s = Scheme::from(b[8])?;
        let key = lms::PublicKey::parse(&b[21..77])?;
        let c = Config {
            n: u32b(&b[9..13]),
            t: u32b(&b[13..17]),
            f: u32b(&b[17..21]),
            native: key.profile,
        }
        .check()?;
        if b.len() != 77 + 32 * c.cap() {
            return Err("manifest length");
        }
        Ok(Self {
            c,
            s,
            key,
            digests: hashes(&b[77..])?,
            pin: expected,
        })
    }
    fn open_compact(public: &Path, expected: Hash, compact_pin: Hash) -> Result<Self> {
        let b = read(&public.join("compact.bin"), 117)?;
        if b.len() != 117
            || &b[..8] != b"SCHBMV01"
            || !equal(&sha256(&[&b]), &compact_pin)
            || !equal(&b[8..40], &expected)
            || &b[40..48] != MAGIC
        {
            return Err("compact manifest pin");
        }
        let b = &b[40..];
        let s = Scheme::from(b[8])?;
        let key = lms::PublicKey::parse(&b[21..77])?;
        let c = Config {
            n: u32b(&b[9..13]),
            t: u32b(&b[13..17]),
            f: u32b(&b[17..21]),
            native: key.profile,
        }
        .check()?;
        Ok(Self {
            c,
            s,
            key,
            digests: Vec::new(),
            pin: expected,
        })
    }
    fn coalition(&self, q: usize) -> u64 {
        if self.s == Scheme::HayDesignated {
            (1 << self.c.t) - 1
        } else {
            quorum_for(self.c, q)
        }
    }
    fn block(&self, public: &Path, q: usize) -> Result<Vec<Hash>> {
        self.c.request(q, &[])?;
        let words = if self.s.hay() {
            1 + self.c.t + self.c.native.h() + self.c.p() * (self.c.b() + 1)
        } else if self.s == Scheme::Aspen {
            self.c.p() + self.c.native.h()
        } else {
            self.c.cells() + self.c.native.h()
        };
        let b = read(&public.join(format!("{q:08}.data")), 32 * words)?;
        if b.len() != 32 * words
            || !equal(
                &sha256(&[&b]),
                self.digests.get(q).ok_or("full repository required")?,
            )
        {
            return Err("leaf authentication");
        }
        hashes(&b)
    }
}
fn append_block(public: &Path, q: usize, v: &[Hash], digests: &mut Vec<Hash>) -> Result<()> {
    let b = v.as_flattened();
    write(&public.join(format!("{q:08}.data")), b)?;
    digests.push(sha256(&[b]));
    Ok(())
}
fn private_dir(root: &Path, i: usize) -> PathBuf {
    root.join(format!("trustee-{i}"))
}
fn export_keys(dir: &Path, keys: &[PKeys]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dir.join("keys.bin"))
        .map_err(|_| "keys create")?;
    for k in keys {
        for (s, v) in &k.base {
            f.write_all(&s.to_be_bytes())
                .and_then(|_| f.write_all(v))
                .map_err(|_| "keys write")?
        }
        f.write_all(k.out.as_flattened())
            .and_then(|_| f.write_all(k.incoming.as_flattened()))
            .map_err(|_| "keys write")?;
    }
    f.sync_all().map_err(|_| "keys sync")
}
/// Bounded streaming version of the same explicit polynomial-sharing profile.
/// Each leaf samples independent coefficients and uses the same public evaluation points.
struct LeafShares {
    ends: Vec<Hash>,
    shares: Vec<Vec<Hash>>,
}
impl Drop for LeafShares {
    fn drop(&mut self) {
        for v in &mut self.shares {
            cleanse(v.as_flattened_mut())
        }
    }
}
fn stream_aspen(
    root: &Path,
    c: Config,
    workers: usize,
    d: &mut Vec<Hash>,
) -> Result<lms::PublicKey> {
    if c.f * 2 >= c.n || !(1..=4).contains(&workers) {
        return Err("ASPEN streaming parameters");
    }
    // Explicit experiment limit, not a cryptographic limit: avoid exhausting local disk.
    if 32u128 * c.n as u128 * c.cells() as u128 * c.cap() as u128 > 2 * 1024 * 1024 * 1024 {
        return Err("ASPEN disk budget");
    }
    let st = states(c, root)?;
    let public = root.join("public");
    fs::create_dir(&public).map_err(|_| "public dir")?;
    let mut files = st
        .iter()
        .map(|t| {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(t.dir.join("keys.bin"))
                .map_err(|_| "keys create")
        })
        .collect::<Result<Vec<_>>>()?;
    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
    let id = random_id(&mut rng)?;
    let basis = (1..=c.n)
        .map(|i| {
            let x = F256::from_u64(i as u64);
            let mut p = F256::ONE;
            (0..c.t)
                .map(|_| {
                    let a = p;
                    p = p.mul(x);
                    a
                })
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let mut ends = Vec::with_capacity(c.cap());
    for start in (0..c.cap()).step_by(workers) {
        let batch = std::thread::scope(|scope| -> Result<Vec<LeafShares>> {
            let mut handles = vec![];
            for q in start..(start + workers).min(c.cap()) {
                let basis = &basis;
                handles.push(scope.spawn(move || -> Result<LeafShares> {
                    let mut rng = OsRandom::new().map_err(|_| "entropy")?;
                    let l = DealerLeaf::generate(&id, q as u32, c.native.ots(), &mut rng)
                        .map_err(|_| "entropy")?;
                    let mut result = LeafShares {
                        ends: l.endpoints(),
                        shares: (0..c.n).map(|_| Vec::with_capacity(c.cells())).collect(),
                    };
                    let mut raw = SecretBytes(vec![0; 32 * (c.t - 1) * c.cells()]);
                    rng.fill(&mut raw.0).map_err(|_| "entropy")?;
                    for a in 0..c.p() {
                        for b in 0..c.b() {
                            let cell = a * c.b() + b;
                            let z = F256::from_bytes(*l.cell(a, b as u8)?);
                            let coeff = raw.0[32 * (c.t - 1) * cell..32 * (c.t - 1) * (cell + 1)]
                                .chunks_exact(32)
                                .map(|x| F256::from_bytes(x.try_into().unwrap()))
                                .collect::<Vec<_>>();
                            for (v, k) in result.shares.iter_mut().zip(basis) {
                                v.push(
                                    coeff
                                        .iter()
                                        .zip(&k[1..])
                                        .fold(z, |acc, (r, k)| acc.add(k.mul(*r)))
                                        .to_bytes(),
                                );
                            }
                        }
                    }
                    Ok(result)
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().map_err(|_| "dealer panic")?)
                .collect()
        })?;
        for l in batch {
            for (f, v) in files.iter_mut().zip(&l.shares) {
                f.write_all(v.as_flattened()).map_err(|_| "share write")?;
            }
            ends.push(l.ends.clone());
        }
    }
    for f in files {
        f.sync_all().map_err(|_| "share sync")?;
    }
    let tree = tree_from(c, id, &ends)?;
    for (q, v) in ends.iter().enumerate() {
        let mut block = v.clone();
        block.extend(tree.path(q as u32)?);
        append_block(&public, q, &block, d)?;
    }
    Ok(tree.key)
}
fn setup(root: &Path, c: Config, s: Scheme, stream: bool, workers: usize) -> Result<Hash> {
    let c = c.check()?;
    let start = Instant::now();
    let public = root.join("public");
    let mut d = vec![];
    let key;
    let kernel_ms;
    if s.hay() {
        let (p, ts) = hay_deal(c, root, s == Scheme::HayDesignated)?;
        kernel_ms = start.elapsed().as_secs_f64() * 1000.;
        fs::create_dir(&public).map_err(|_| "public dir")?;
        for (q, l) in p.leaves.iter().enumerate() {
            let mut v = vec![l.r];
            v.extend_from_slice(&l.checks);
            v.extend_from_slice(&l.path);
            v.extend_from_slice(&l.cells);
            append_block(&public, q, &v, &mut d)?;
        }
        for t in &ts {
            write(&t.state.dir.join("keys.bin"), &t.key)?;
        }
        key = p.key.clone();
    } else if s == Scheme::Aspen && stream {
        key = stream_aspen(root, c, workers, &mut d)?;
        kernel_ms = start.elapsed().as_secs_f64() * 1000.;
    } else if s == Scheme::Aspen {
        let (p, ts) = aspen_deal(c, root)?;
        kernel_ms = start.elapsed().as_secs_f64() * 1000.;
        fs::create_dir(&public).map_err(|_| "public dir")?;
        for q in 0..c.cap() {
            let mut v = p.ends[q].clone();
            v.extend(p.tree.path(q as u32)?);
            append_block(&public, q, &v, &mut d)?;
        }
        for t in &ts {
            write(&t.state.dir.join("keys.bin"), t.shares.as_flattened())?;
        }
        key = p.tree.key.clone();
    } else {
        let (p, ts) = prawns_deal_inner(c, root, s == Scheme::Indexed)?;
        kernel_ms = start.elapsed().as_secs_f64() * 1000.;
        fs::create_dir(&public).map_err(|_| "public dir")?;
        for q in 0..c.cap() {
            let mut v = p.tables[q].clone();
            v.extend(p.tree.path(q as u32)?);
            append_block(&public, q, &v, &mut d)?;
        }
        for t in &ts {
            export_keys(&t.state.dir, &t.keys)?;
        }
        key = p.tree.key.clone();
    }
    let mut b = MAGIC.to_vec();
    b.push(s as u8);
    for x in [c.n, c.t, c.f] {
        b.extend_from_slice(&(x as u32).to_be_bytes());
    }
    b.extend_from_slice(&key.encode());
    b.extend_from_slice(d.as_flattened());
    let pin = sha256(&[&b]);
    let mut compact = b"SCHBMV01".to_vec();
    compact.extend_from_slice(&pin);
    compact.extend_from_slice(&b[..77]);
    let compact_pin = sha256(&[&compact]);
    write(&public.join("compact.bin"), &compact)?;
    write(&public.join("manifest.bin"), &b)?;
    write(&public.join("native.pk"), &key.encode())?;
    for i in 0..c.n {
        let dir = private_dir(root, i);
        let mut p = pin.to_vec();
        p.extend_from_slice(&(i as u32).to_be_bytes());
        write(&dir.join("provision.bin"), &p)?;
        write(&dir.join("compact.pin"), &compact_pin)?;
        disk_state::init(&dir, &pin, i)?;
    }
    for dir in [&public, root] {
        File::open(dir)
            .and_then(|f| f.sync_all())
            .map_err(|_| "directory sync")?;
    }
    eprintln!(
        "kernel_ms={kernel_ms:.3} total_ms={:.3}",
        start.elapsed().as_secs_f64() * 1000.
    );
    Ok(pin)
}
struct SecretBytes(Vec<u8>);
impl Drop for SecretBytes {
    fn drop(&mut self) {
        cleanse(&mut self.0)
    }
}
fn private_record(dir: &Path, offset: u64, len: usize) -> Result<SecretBytes> {
    let f = File::open(dir.join("keys.bin")).map_err(|_| "private keys")?;
    let mut b = SecretBytes(vec![0; len]);
    f.read_exact_at(&mut b.0, offset)
        .map_err(|_| "private read")?;
    Ok(b)
}
fn provision(public: &Path, dir: &Path) -> Result<(Meta, usize)> {
    provision_view(public, dir, false)
}
fn provision_view(public: &Path, dir: &Path, compact: bool) -> Result<(Meta, usize)> {
    let p = read(&dir.join("provision.bin"), 36)?;
    if p.len() != 36 {
        return Err("provision");
    }
    let expected = p[..32].try_into().unwrap();
    let m = if compact {
        let cp = read(&dir.join("compact.pin"), 32)?;
        Meta::open_compact(
            public,
            expected,
            cp.try_into().map_err(|_| "compact pin length")?,
        )?
    } else {
        Meta::open(public, expected)?
    };
    let i = u32b(&p[32..]);
    if i >= m.c.n {
        return Err("identity");
    }
    Ok((m, i))
}
fn encode_share(s: &Share) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + 32 * s.words.len());
    b.extend_from_slice(&(s.i as u32).to_be_bytes());
    b.extend_from_slice(&(s.q as u32).to_be_bytes());
    b.extend_from_slice(&s.j.to_be_bytes());
    b.extend_from_slice(s.words.as_flattened());
    b
}
fn decode_share(b: &[u8], len: usize) -> Result<Share> {
    if b.len() != 16 + 32 * len {
        return Err("share size");
    }
    Ok(Share {
        i: u32b(&b[..4]),
        q: u32b(&b[4..8]),
        j: u64::from_be_bytes(b[8..16].try_into().unwrap()),
        words: hashes(&b[16..])?,
    })
}
fn parse_shares(args: &[String], len: usize, c: Config) -> Result<Vec<Share>> {
    if args.len() != c.t {
        return Err("share count");
    }
    args.iter()
        .map(|p| decode_share(&read(Path::new(p), 16 + 32 * len)?, len))
        .collect()
}
fn first(m: &Meta, dir: &Path, i: usize, q: usize, msg: &[u8], j: u64) -> Result<Share> {
    let c = m.c;
    c.request(q, msg)?;
    c.quorum(j)?;
    if j & (1 << i) == 0 || m.s.hay() && m.coalition(q) != j {
        return Err("member or allocation");
    }
    let (_guard, _) = disk_state::consume(
        dir,
        &m.pin,
        i,
        q,
        1,
        if m.s.hay() { Some(msg) } else { None },
    )?;
    let id = &m.key.id;
    let words;
    if m.s.hay() {
        let k = private_record(dir, 0, 32)?;
        let k: &Hash = k.0.as_slice().try_into().unwrap();
        let mut v = vec![hp(k, id, q, 1, 0, 0, &[])];
        for kidx in 0..c.t {
            v.push(hp(k, id, q, 2, kidx, 0, &[]))
        }
        words = v;
    } else if m.s == Scheme::Aspen {
        let data = private_record(dir, (q * c.cells() * 32) as u64, c.cells() * 32)?;
        words = ds(c, id, q, &ZERO, msg)
            .iter()
            .enumerate()
            .map(|(a, &b)| {
                if b as usize == c.b() {
                    ZERO
                } else {
                    let off = 32 * (a * c.b() + b as usize);
                    data.0[off..off + 32].try_into().unwrap()
                }
            })
            .collect();
    } else {
        let count = choose(c.n - 1, c.t - 1) as usize;
        let len = 40 * count + 32 * (2 * c.n - 1);
        let k = private_record(
            dir,
            if m.s == Scheme::Indexed {
                0
            } else {
                (q * len) as u64
            },
            len,
        )?;
        let base = &k.0[..40 * count];
        let pair = &k.0[40 * count..]; // select public key assignment once, not once per chain coordinate
        let assigned = base
            .chunks_exact(40)
            .filter(|x| {
                let s = u64::from_be_bytes(x[..8].try_into().unwrap());
                (j & !s).trailing_zeros() as usize == i
            })
            .map(|x| <&Hash>::try_from(&x[8..]).unwrap())
            .collect::<Vec<_>>();
        words = ds(c, id, q, &ZERO, msg)
            .iter()
            .enumerate()
            .map(|(a, &b)| {
                let mut y = ZERO;
                for key in &assigned {
                    xor(&mut y, &pf(key, id, q, a, b as usize))
                }
                for u in ids(j, c.n) {
                    if u != i {
                        let off = 32 * u;
                        let incoming = 32 * (c.n + if u < i { u } else { u - 1 });
                        xor(
                            &mut y,
                            &ph(
                                pair[off..off + 32].try_into().unwrap(),
                                id,
                                q,
                                a,
                                b as usize,
                                j,
                                msg,
                            ),
                        );
                        xor(
                            &mut y,
                            &ph(
                                pair[incoming..incoming + 32].try_into().unwrap(),
                                id,
                                q,
                                a,
                                b as usize,
                                j,
                                msg,
                            ),
                        );
                    }
                }
                y
            })
            .collect();
    }
    Ok(Share { i, q, j, words })
}
fn prepare(m: &Meta, public: &Path, q: usize, s: &[Share]) -> Result<Vec<Hash>> {
    if !m.s.hay() {
        return Err("not Haystack");
    }
    let j = m.coalition(q);
    let v = collect(m.c, q, j, s, 1 + m.c.t)?;
    let mut w = m.block(public, q)?[..1 + m.c.t].to_vec();
    for s in v {
        for (a, b) in w.iter_mut().zip(&s.words) {
            xor(a, b)
        }
    }
    Ok(w)
}
fn second(m: &Meta, dir: &Path, i: usize, q: usize, ctx: &[u8]) -> Result<Share> {
    let c = m.c;
    c.request(q, &[])?;
    if !m.s.hay() || ctx.len() != 64 {
        return Err("context");
    }
    let j = m.coalition(q);
    if j & (1 << i) == 0 {
        return Err("member");
    }
    let (_guard, msg) = disk_state::consume(dir, &m.pin, i, q, 2, None)?;
    let k = private_record(dir, 0, 32)?;
    let k: &Hash = k.0.as_slice().try_into().unwrap();
    let r: &Hash = ctx[..32].try_into().unwrap();
    if !equal(&ctx[32..], &hp(k, &m.key.id, q, 0, 0, 0, r)) {
        return Err("randomizer authentication");
    }
    let mut words = ds(c, &m.key.id, q, r, &msg)
        .iter()
        .enumerate()
        .map(|(a, &b)| hp(k, &m.key.id, q, 4, a, b as usize, &[]))
        .collect::<Vec<_>>();
    for a in 0..c.native.h() {
        words.push(hp(k, &m.key.id, q, 3, a, 0, &[]))
    }
    Ok(Share { i, q, j, words })
}
fn combine(
    m: &Meta,
    public: &Path,
    q: usize,
    msg: &[u8],
    j: u64,
    r: &Hash,
    s: &[Share],
) -> Result<Vec<u8>> {
    let c = m.c;
    c.request(q, msg)?;
    let data = m.block(public, q)?;
    let digits = ds(c, &m.key.id, q, r, msg);
    let mut cut = vec![];
    let mut path;
    if m.s.hay() {
        if j != m.coalition(q) {
            return Err("allocation");
        }
        let v = collect(c, q, j, s, c.p() + c.native.h())?;
        path = data[1 + c.t..1 + c.t + c.native.h()].to_vec();
        let cells = &data[1 + c.t + c.native.h()..];
        for (a, &b) in digits.iter().enumerate() {
            let mut y = cells[a * (c.b() + 1) + b as usize];
            for x in &v {
                xor(&mut y, &x.words[a])
            }
            cut.push(y)
        }
        for x in v {
            for (a, b) in path.iter_mut().zip(&x.words[c.p()..]) {
                xor(a, b)
            }
        }
    } else {
        if r != &ZERO {
            return Err("fixed randomizer");
        }
        let v = collect(c, q, j, s, c.p())?;
        if m.s == Scheme::Aspen {
            path = data[c.p()..].to_vec();
            let x = ids(j, c.n)
                .map(|i| F256::from_u64((i + 1) as u64))
                .collect::<Vec<_>>();
            let w = weights(&x, F256::ZERO)?;
            for (a, &b) in digits.iter().enumerate() {
                if b as usize == c.b() {
                    cut.push(data[a]);
                } else {
                    cut.push(
                        v.iter()
                            .zip(&w)
                            .fold(F256::ZERO, |z, (s, w)| {
                                z.add(w.mul(F256::from_bytes(s.words[a])))
                            })
                            .to_bytes(),
                    );
                }
            }
        } else {
            path = data[c.cells()..].to_vec();
            for (a, &b) in digits.iter().enumerate() {
                let b = b as usize;
                let mut y = if b == 0 {
                    ZERO
                } else {
                    data[a * c.b() + b - 1]
                };
                if b != c.b() {
                    for x in &v {
                        xor(&mut y, &x.words[a])
                    }
                }
                cut.push(y)
            }
        }
    }
    sign_out(&m.key, q, r, msg, &cut, &path)
}
pub fn cli(a: &[String]) -> Result<()> {
    let n = |s: &str| s.parse::<usize>().map_err(|_| "integer");
    let j = |s: &str| s.parse::<u64>().map_err(|_| "quorum");
    match a.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["probe-init", public, dir, mode, count] => {
            let count = n(count)?;
            if !(1..=10000).contains(&count) {
                return Err("probe count");
            }
            let start = std::time::Instant::now();
            for _ in 0..count {
                let m = if *mode == "compact" {
                    provision_view(Path::new(public), Path::new(dir), true)?
                } else if *mode == "fresh" {
                    provision(Path::new(public), Path::new(dir))?
                } else {
                    return Err("probe mode");
                };
                std::hint::black_box(&m);
            }
            println!("{}", start.elapsed().as_nanos() as f64 / count as f64);
            Ok(())
        }
        ["dealer", scheme, root, ns, t, f, h] => {
            let c = Config {
                n: n(ns)?,
                t: n(t)?,
                f: n(f)?,
                native: Lms::new(n(h)?.try_into().map_err(|_| "height")?, lms::Ots::W4)?,
            };
            println!(
                "Trusted manifest pin: {}",
                hex(&setup(
                    Path::new(root),
                    c,
                    Scheme::parse(scheme)?,
                    *scheme == "aspen-stream",
                    4
                )?)
            );
            Ok(())
        }
        [
            mode @ ("resident-trustee" | "resident-trustee-compact"),
            pubdir,
            dir,
            "--trusted-local-benchmark",
        ] => {
            let (m, i) = provision_view(
                Path::new(pubdir),
                Path::new(dir),
                *mode == "resident-trustee-compact",
            )?;
            schbs_core::resident::serve(|a| match a {
                ["sign", q, msg, quorum, out, "--approve"] => {
                    let s = first(
                        &m,
                        Path::new(dir),
                        i,
                        n(q)?,
                        &read(Path::new(msg), MAX_MSG)?,
                        j(quorum)?,
                    )?;
                    write(Path::new(out), &encode_share(&s))
                }
                ["sign2", q, ctx, out, "--approve"] => {
                    let s = second(&m, Path::new(dir), i, n(q)?, &read(Path::new(ctx), 64)?)?;
                    write(Path::new(out), &encode_share(&s))
                }
                _ => Err("trustee command"),
            })
        }
        ["resident-combiner", pubdir, p] => {
            let m = Meta::open(Path::new(pubdir), pin(p)?)?;
            schbs_core::resident::serve(|a| match a {
                ["prepare", q, out, rest @ ..] => {
                    let args = rest.iter().map(|s| s.to_string()).collect::<Vec<_>>();
                    let s = parse_shares(&args, 1 + m.c.t, m.c)?;
                    let v = prepare(&m, Path::new(pubdir), n(q)?, &s)?;
                    write(Path::new(out), v.as_flattened())
                }
                ["combine", q, msg, quorum, ctx, out, rest @ ..] => {
                    let r = if m.s.hay() {
                        let b = read(Path::new(ctx), 32 * (1 + m.c.t))?;
                        if b.len() != 32 * (1 + m.c.t) {
                            return Err("context length");
                        }
                        b[..32].try_into().unwrap()
                    } else {
                        ZERO
                    };
                    let args = rest.iter().map(|s| s.to_string()).collect::<Vec<_>>();
                    let s = parse_shares(
                        &args,
                        m.c.p() + if m.s.hay() { m.c.native.h() } else { 0 },
                        m.c,
                    )?;
                    let sig = combine(
                        &m,
                        Path::new(pubdir),
                        n(q)?,
                        &read(Path::new(msg), MAX_MSG)?,
                        j(quorum)?,
                        &r,
                        &s,
                    )?;
                    write(Path::new(out), &sig)
                }
                _ => Err("combiner command"),
            })
        }
        [
            mode @ ("sign" | "sign-compact"),
            pubdir,
            dir,
            q,
            msg,
            quorum,
            out,
            "--approve",
        ] => {
            let (m, i) =
                provision_view(Path::new(pubdir), Path::new(dir), *mode == "sign-compact")?;
            let s = first(
                &m,
                Path::new(dir),
                i,
                n(q)?,
                &read(Path::new(msg), MAX_MSG)?,
                j(quorum)?,
            )?;
            write(Path::new(out), &encode_share(&s))
        }
        ["prepare", pubdir, p, q, out, rest @ ..] => {
            let m = Meta::open(Path::new(pubdir), pin(p)?)?;
            let args = rest.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let s = parse_shares(&args, 1 + m.c.t, m.c)?;
            let v = prepare(&m, Path::new(pubdir), n(q)?, &s)?;
            write(Path::new(out), v.as_flattened())
        }
        [
            mode @ ("sign2" | "sign2-compact"),
            pubdir,
            dir,
            q,
            ctx,
            out,
            "--approve",
        ] => {
            let (m, i) =
                provision_view(Path::new(pubdir), Path::new(dir), *mode == "sign2-compact")?;
            let s = second(&m, Path::new(dir), i, n(q)?, &read(Path::new(ctx), 64)?)?;
            write(Path::new(out), &encode_share(&s))
        }
        ["combine", pubdir, p, q, msg, quorum, ctx, out, rest @ ..] => {
            let m = Meta::open(Path::new(pubdir), pin(p)?)?;
            let r = if m.s.hay() {
                let b = read(Path::new(ctx), 32 * (1 + m.c.t))?;
                if b.len() != 32 * (1 + m.c.t) {
                    return Err("context length");
                }
                b[..32].try_into().unwrap()
            } else {
                ZERO
            };
            let args = rest.iter().map(|s| s.to_string()).collect::<Vec<_>>();
            let s = parse_shares(
                &args,
                m.c.p() + if m.s.hay() { m.c.native.h() } else { 0 },
                m.c,
            )?;
            let sig = combine(
                &m,
                Path::new(pubdir),
                n(q)?,
                &read(Path::new(msg), MAX_MSG)?,
                j(quorum)?,
                &r,
                &s,
            )?;
            write(Path::new(out), &sig)
        }
        _ => Err(
            "baseline-disk usage: dealer SCHEME ROOT N T F H | sign PUBLIC PRIVATE Q MSG QUORUM OUT --approve | prepare PUBLIC PIN Q OUT RECEIPTS... | sign2 PUBLIC PRIVATE Q CONTEXT OUT --approve | combine PUBLIC PIN Q MSG QUORUM CONTEXT_OR_DASH OUT OPENINGS...",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use schbs_core::lms::Ots;
    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn tmp() -> Tmp {
        let mut r = OsRandom::new().unwrap();
        let key = rand(&mut r).unwrap();
        Tmp(std::env::temp_dir().join(format!(
            "disk-test-{}-{}",
            std::process::id(),
            hex(&key[..8])
        )))
    }
    fn cfg() -> Config {
        Config {
            n: 4,
            t: 3,
            f: 1,
            native: Lms::new(5, Ots::W4).unwrap(),
        }
    }
    #[test]
    fn disk_roundtrip_and_state() {
        for s in [
            Scheme::Hay,
            Scheme::HayDesignated,
            Scheme::Aspen,
            Scheme::Prawns,
            Scheme::Indexed,
        ] {
            let d = tmp();
            let c = cfg();
            let p = setup(&d.0, c, s, false, 1).unwrap();
            let pubdir = d.0.join("public");
            let m = Meta::open(&pubdir, p).unwrap();
            let q = 0;
            let j = m.coalition(q);
            let msg = b"disk research test";
            let ids = ids(j, c.n).collect::<Vec<_>>();
            let v = ids
                .iter()
                .map(|&i| {
                    let dir = private_dir(&d.0, i);
                    let (mm, ii) = provision(&pubdir, &dir).unwrap();
                    assert_eq!(i, ii);
                    let a = first(&mm, &dir, i, q, msg, j).unwrap();
                    assert!(first(&mm, &dir, i, q, b"conflicting", j).is_err());
                    decode_share(&encode_share(&a), a.words.len()).unwrap()
                })
                .collect::<Vec<_>>();
            let (mut r, mut opens) = (ZERO, v);
            if s.hay() {
                let w = prepare(&m, &pubdir, q, &opens).unwrap();
                r = w[0];
                opens = ids
                    .iter()
                    .enumerate()
                    .map(|(k, &i)| {
                        let dir = private_dir(&d.0, i);
                        let mut ctx = r.to_vec();
                        ctx.extend_from_slice(&w[k + 1]);
                        let a = second(&m, &dir, i, q, &ctx).unwrap();
                        assert!(second(&m, &dir, i, q, &ctx).is_err());
                        a
                    })
                    .collect();
            }
            let sig = combine(&m, &pubdir, q, msg, j, &r, &opens).unwrap();
            assert!(lms::verify(&m.key, msg, &sig));
            assert!(!lms::verify(&m.key, b"wrong", &sig));
            assert!(combine(&m, &pubdir, q, msg, j, &r, &opens[..2]).is_err());
            let mut bad = opens.clone();
            bad[0] = bad[1].clone();
            assert!(combine(&m, &pubdir, q, msg, j, &r, &bad).is_err());
            let file = pubdir.join("00000000.data");
            let mut b = fs::read(&file).unwrap();
            b[0] ^= 1;
            fs::write(&file, b).unwrap();
            assert!(combine(&m, &pubdir, q, msg, j, &r, &opens).is_err());
            assert!(Meta::open(&pubdir, [1; 32]).is_err());
        }
    }
    #[test]
    fn stream_aspen_sign() {
        let d = tmp();
        let c = cfg();
        let p = setup(&d.0, c, Scheme::Aspen, true, 4).unwrap();
        let pubdir = d.0.join("public");
        let m = Meta::open(&pubdir, p).unwrap();
        let q = 31;
        let j = quorum_for(c, q);
        let msg = b"last leaf";
        let v = ids(j, c.n)
            .map(|i| first(&m, &private_dir(&d.0, i), i, q, msg, j).unwrap())
            .collect::<Vec<_>>();
        assert!(combine(&m, &pubdir, q, msg, j, &ZERO, &v).is_ok());
    }
    #[test]
    fn prawns_preselection_matches_reference() {
        for indexed in [false, true] {
            let d = tmp();
            let c = cfg();
            let p = setup(
                &d.0,
                c,
                if indexed {
                    Scheme::Indexed
                } else {
                    Scheme::Prawns
                },
                false,
                1,
            )
            .unwrap();
            let m = Meta::open(&d.0.join("public"), p).unwrap();
            let q = 7;
            let j = quorum_for(c, q);
            let msg = b"same context";
            let count = choose(c.n - 1, c.t - 1) as usize;
            let len = 40 * count + 32 * (2 * c.n - 1);
            for i in ids(j, c.n) {
                let dir = private_dir(&d.0, i);
                let rec =
                    private_record(&dir, if indexed { 0 } else { (q * len) as u64 }, len).unwrap();
                let base = rec.0[..40 * count]
                    .chunks_exact(40)
                    .map(|x| {
                        (
                            u64::from_be_bytes(x[..8].try_into().unwrap()),
                            x[8..].try_into().unwrap(),
                        )
                    })
                    .collect();
                let pair = hashes(&rec.0[40 * count..]).unwrap();
                let keys = PKeys {
                    base,
                    out: pair[..c.n].to_vec(),
                    incoming: pair[c.n..].to_vec(),
                };
                let tr = PrawnsTrustee {
                    c,
                    id: m.key.id,
                    i,
                    state: State { dir: dir.clone() },
                    keys: vec![keys],
                };
                let expected = ds(c, &m.key.id, q, &ZERO, msg)
                    .iter()
                    .enumerate()
                    .map(|(a, &b)| tr.eval(q, a, b as usize, j, msg).unwrap())
                    .collect::<Vec<_>>();
                assert_eq!(first(&m, &dir, i, q, msg, j).unwrap().words, expected);
            }
        }
    }
    #[test]
    fn haystack_context_supersession_and_burn() {
        let d = tmp();
        let c = cfg();
        let p = setup(&d.0, c, Scheme::Hay, false, 1).unwrap();
        let m = Meta::open(&d.0.join("public"), p).unwrap();
        let dir = private_dir(&d.0, 0);
        let q = 0;
        let j = m.coalition(q);
        first(&m, &dir, 0, q, b"one", j).unwrap();
        let q2 = 1;
        let j2 = m.coalition(q2);
        first(&m, &dir, 0, q2, b"two", j2).unwrap();
        assert!(second(&m, &dir, 0, q, &[0; 64]).is_err());
        assert!(second(&m, &dir, 0, q2, &[0; 64]).is_err());
        assert!(second(&m, &dir, 0, q2, &[0; 64]).is_err());
        assert!(first(&m, &dir, 0, q, b"one", j).is_err());
    }
}
