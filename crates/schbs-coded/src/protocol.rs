//! Authenticated one-round openings and public combination. No private corrections at trustee.
use crate::{repository::DataBlock, wire::*, *};
use schbs_core::{
    bch,
    encoding::unembed,
    field::weights,
    hash::equal,
    lms::{self, digest},
    sharing::{self, Rows},
};
#[derive(Clone, Debug)]
pub struct Opening {
    i: u32,
    q: u32,
    labels: Vec<Hash>,
    tags: Vec<Hash>,
}
impl Opening {
    pub fn identity(&self) -> u32 {
        self.i
    }
    pub fn leaf(&self) -> u32 {
        self.q
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 + 64 * self.labels.len());
        put(&mut b, self.i);
        put(&mut b, self.q);
        for (l, t) in self.labels.iter().zip(&self.tags) {
            hashes(&mut b, &[*l, *t]);
        }
        b
    }
    pub fn parse(b: &[u8], p: Parameters, q: u32) -> Result<Self> {
        let p = p.validate()?;
        if b.len() != p.opening_len() {
            return Err("opening length");
        };
        let mut r = Reader::new(b);
        let i = r.u32()?;
        let qq = r.u32()?;
        p.check(i, qq)?;
        if qq != q {
            return Err("opening leaf");
        };
        let mut labels = Vec::with_capacity(p.u());
        let mut tags = Vec::with_capacity(p.u());
        for _ in 0..p.u() {
            labels.push(r.hash()?);
            tags.push(r.hash()?);
        }
        r.finish()?;
        Ok(Self { i, q, labels, tags })
    }
}
pub struct Trustee<'a> {
    repo: &'a crate::repository::TrusteeView,
    provision: Provision,
}
impl<'a> Trustee<'a> {
    pub fn new(repo: &'a crate::repository::TrusteeView, provision: Provision) -> Result<Self> {
        repo.parameters().check(provision.i, 0)?;
        if !equal(&repo.pin(), &provision.pin) {
            return Err("provision setup");
        };
        Ok(Self { repo, provision })
    }
    pub fn sign(&self, q: u32, message: &[u8], approved: bool) -> Result<Opening> {
        let p = self.repo.parameters();
        let i = self.provision.i;
        p.check(i, q)?;
        if !approved || message.len() > MAX_MESSAGE {
            return Err("approval or message limit");
        };
        let ns = self.repo.namespace();
        let d = digest(&ns.native_id, q, &[0; 32], message);
        let beta = lms::beta(p.native.ots(), &d);
        let _lock = crate::state::consume(&self.provision.state, &self.provision.pin, i, q, &d)?;
        let l = Labels::new(ns, i, q, &self.provision.seed, p.u(), false);
        let mut labels = Vec::with_capacity(p.u());
        let mut tags = Vec::with_capacity(p.u());
        for (b, &e) in beta.iter().enumerate() {
            let mut other = xor(&l.base[b], &l.delta);
            if e == 0 {
                labels.push(l.base[b]);
                tags.push(h(ns, Domain::CTag, &[i, q, b as u32, 1], &other));
            } else {
                labels.push(other);
                tags.push(h(ns, Domain::CTag, &[i, q, b as u32, 0], &l.base[b]));
            }
            cleanse(&mut other);
        }
        Ok(Opening { i, q, labels, tags })
    }
}
struct Context {
    q: u32,
    beta: Vec<u8>,
    digits: Vec<u8>,
    code: [u8; 490],
}
impl Context {
    fn new(repo: &Repository, q: u32, msg: &[u8]) -> Result<Self> {
        let p = repo.parameters();
        p.check(1, q)?;
        if msg.len() > MAX_MESSAGE {
            return Err("message limit");
        };
        let d = digest(&repo.namespace().native_id, q, &[0; 32], msg);
        Ok(Self {
            q,
            beta: lms::beta(p.native.ots(), &d),
            digits: lms::digits(p.native.ots(), &d),
            code: bch::encode(&d),
        })
    }
}
fn authenticate(repo: &Repository, c: &Context, roots: &[Hash], o: &Opening) -> Result<()> {
    let p = repo.parameters();
    p.check(o.i, o.q)?;
    if o.q != c.q || o.labels.len() != p.u() || o.tags.len() != p.u() {
        return Err("opening context");
    };
    let ns = repo.namespace();
    let mut tags = Vec::with_capacity(64 * p.u());
    for (b, &e) in c.beta.iter().enumerate() {
        let t = h(
            ns,
            Domain::CTag,
            &[o.i, o.q, b as u32, e as u32],
            &o.labels[b],
        );
        if e == 0 {
            hashes(&mut tags, &[t, o.tags[b]])
        } else {
            hashes(&mut tags, &[o.tags[b], t])
        }
    }
    if !equal(
        &h(ns, Domain::CRoot, &[o.i, o.q], &tags),
        &roots[o.i as usize - 1],
    ) {
        return Err("opening authentication");
    };
    Ok(())
}
fn expand(repo: &Repository, c: &Context, data: &DataBlock, o: &Opening) -> Vec<Option<Rows>> {
    let p = repo.parameters();
    let ns = repo.namespace();
    let w = p.native.ots().w();
    let codes = code_labels(&o.labels);
    let mut out = Vec::with_capacity(c.digits.len());
    for (j, &ell) in c.digits.iter().enumerate() {
        if ell == p.native.ots().b() {
            out.push(None);
            continue;
        }
        let mut ma = RawAddress::new(ns, Domain::CMask, o.i, o.q, j as u32);
        let mut da = RawAddress::new(ns, Domain::CData, o.i, o.q, j as u32);
        let mut masks = Vec::with_capacity(490);
        for (k, &e) in c.code.iter().enumerate() {
            let u = ma.raw(k as u32, e as u32, &codes[k]);
            masks.push(if e == 0 {
                u
            } else {
                u.add(data.mask(p, o.i, j, k))
            });
        }
        let tuple = o.labels[j * w..(j + 1) * w].as_flattened();
        let d = (0..29)
            .map(|k| {
                da.raw(ell as u32, k as u32, tuple)
                    .add(data.data(p, o.i, j, ell, k))
            })
            .collect();
        out.push(Some(Rows { data: d, masks }));
    }
    out
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evaluation {
    Protected([F9; 29]),
    Terminal(Hash),
}
/// Standalone individual binding interface, returning the genuine decoded evaluation if accepted.
pub fn check_decode(repo: &Repository, q: u32, msg: &[u8], o: &Opening) -> Result<Vec<Evaluation>> {
    let c = Context::new(repo, q, msg)?;
    let roots = repo.roots(q)?;
    authenticate(repo, &c, &roots, o)?;
    let data = repo.data(q)?;
    let g = bch::directions();
    let a = alpha(o.i);
    expand(repo, &c, &data, o)
        .into_iter()
        .enumerate()
        .map(|(j, r)| match r {
            None => Ok(Evaluation::Terminal(data.ends[j])),
            Some(r) => Ok(Evaluation::Protected(sharing::direct(
                &[r],
                &g,
                &[F9::ONE],
                &[a],
            )?)),
        })
        .collect()
}
/// Authenticate all selected distinct trustees first. Invalid responses ignored, never used in reconstruction.
/// Same quorum for every chain; direct and fused paths differ only in linear arithmetic.
pub fn combine(
    repo: &Repository,
    q: u32,
    msg: &[u8],
    openings: &[Opening],
    fused: bool,
) -> Result<Vec<u8>> {
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(4);
    combine_with_workers(repo, q, msg, openings, fused, workers)
}
/// Public expansion uses independent workers on already authenticated openings.
/// Worker count is a local resource policy, not a cryptographic parameter.
pub fn combine_with_workers(
    repo: &Repository,
    q: u32,
    msg: &[u8],
    openings: &[Opening],
    fused: bool,
    workers: usize,
) -> Result<Vec<u8>> {
    if !(1..=16).contains(&workers) {
        return Err("worker limit");
    }
    let p = repo.parameters();
    let c = Context::new(repo, q, msg)?;
    if openings.len() > 2 * p.n as usize {
        return Err("batch limit");
    };
    let roots = repo.roots(q)?;
    let mut selected = Vec::new();
    let mut seen = vec![false; p.n as usize];
    for o in openings {
        if authenticate(repo, &c, &roots, o).is_ok() && !seen[o.i as usize - 1] {
            seen[o.i as usize - 1] = true;
            selected.push(o);
            if selected.len() == p.t as usize {
                break;
            }
        }
    }
    if selected.len() != p.t as usize {
        return Err("insufficient authenticated identities");
    };
    let data = repo.data(q)?;
    let a: Vec<_> = selected.iter().map(|o| alpha(o.i)).collect();
    let lambda = weights(&a, F9::ZERO)?;
    let g = bch::directions();
    let mut expanded: Vec<_> = if workers == 1 {
        selected
            .iter()
            .map(|o| expand(repo, &c, &data, o))
            .collect()
    } else {
        let chunk = selected.len().div_ceil(workers);
        std::thread::scope(|scope| -> Result<Vec<_>> {
            let (c, data) = (&c, &data);
            let jobs: Vec<_> = selected
                .chunks(chunk)
                .map(|part| {
                    scope.spawn(move || {
                        part.iter()
                            .map(|o| expand(repo, c, data, o))
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut rows = Vec::with_capacity(selected.len());
            for job in jobs {
                rows.extend(job.join().map_err(|_| "combiner worker panic")?);
            }
            Ok(rows)
        })?
    };
    let mut cut = Vec::with_capacity(c.digits.len());
    for (j, &ell) in c.digits.iter().enumerate() {
        if ell == p.native.ots().b() {
            cut.push(data.ends[j]);
            continue;
        }
        let rows: Vec<_> = expanded
            .iter_mut()
            .map(|r| r[j].take().expect("nonterminal"))
            .collect();
        let z = if fused {
            sharing::fused(&rows, &g, &lambda, &a)?
        } else {
            sharing::direct(&rows, &g, &lambda, &a)?
        };
        cut.push(unembed(&z)?);
    }
    let sig = lms::serialize_signature(p.native, q, &[0; 32], &cut, &repo.path(q)?)?;
    if !lms::verify(repo.public_key(), msg, &sig) {
        return Err("native verification failed");
    };
    Ok(sig)
}
