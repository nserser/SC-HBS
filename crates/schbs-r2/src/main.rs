//! Local role-separated CLI. Approval is an explicit trusted operator action, not an RPC flag.
use schbs_core::{
    Hash, Result,
    lms::{self, Lms, Ots},
};
use schbs_r2::{
    Context, Opening, Parameters, Provision, Receipt, Repository, Trustee, TrusteeView, combine,
    dealer, prepare,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
fn path(s: &str) -> &Path {
    Path::new(s)
}
fn number(s: &str) -> Result<u32> {
    s.parse().map_err(|_| "integer")
}
fn small(s: &str) -> Result<u16> {
    u16::try_from(number(s)?).map_err(|_| "integer range")
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn pin(s: &str) -> Result<Hash> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err("pin hex");
    };
    let mut b = [0; 32];
    for (i, x) in b.iter_mut().enumerate() {
        *x = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| "pin hex")?
    }
    Ok(b)
}
fn read(p: &str, limit: usize) -> Result<Vec<u8>> {
    let f = File::open(p).map_err(|_| "input open")?;
    let mut b = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "input read")?;
    if b.len() > limit {
        return Err("input limit");
    };
    Ok(b)
}
fn write(p: &str, b: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(p)
        .map_err(|_| "output exists or inaccessible")?;
    f.write_all(b)
        .and_then(|_| f.sync_all())
        .map_err(|_| "output write")
}
fn ots(s: &str) -> Result<Ots> {
    match s {
        "1" => Ok(Ots::W1),
        "2" => Ok(Ots::W2),
        "4" => Ok(Ots::W4),
        "8" => Ok(Ots::W8),
        _ => Err("width"),
    }
}
fn run(a: &[String]) -> Result<()> {
    let a: Vec<_> = a.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["probe-init", public, private, mode, count] => {
            let count = number(count)?;
            if !(1..=10000).contains(&count) {
                return Err("probe count");
            }
            let start = std::time::Instant::now();
            for _ in 0..count {
                let p = Provision::open(path(private))?;
                match *mode {
                    "fresh" => {
                        std::hint::black_box(Repository::open(path(public), p.pin())?);
                    }
                    "light" => {
                        std::hint::black_box(TrusteeView::open(path(public), p.pin())?);
                    }
                    "compact" => {
                        std::hint::black_box(p.compact_view(path(public))?);
                    }
                    _ => return Err("probe mode"),
                };
                std::hint::black_box(&p);
            }
            println!("{}", start.elapsed().as_nanos() as f64 / count as f64);
            Ok(())
        }

        ["dealer", root, n, t, r, f, h, w, wr, workers] => {
            let p = Parameters {
                n: small(n)?,
                t: small(t)?,
                r: small(r)?,
                f: small(f)?,
                native: Lms::new(u8::try_from(number(h)?).map_err(|_| "height")?, ots(w)?)?,
                receipt: ots(wr)?,
            };
            let v = dealer(path(root), p, number(workers)? as usize)?;
            println!("Trusted manifest pin: {}", hex(&v));
            Ok(())
        }
        [
            mode @ ("sign1" | "sign1-light" | "sign1-compact"),
            public,
            private,
            q,
            msg,
            out,
            "--approve",
        ] => {
            let p = Provision::open(path(private))?;
            let m = read(msg, schbs_r2::MAX_MESSAGE)?;
            let r = if *mode != "sign1" {
                let view = if *mode == "sign1-compact" {
                    p.compact_view(path(public))?
                } else {
                    TrusteeView::open(path(public), p.pin())?
                };
                Trustee::new(&view, p)?.sign1(number(q)?, &m, true)?
            } else {
                let repo = Repository::open(path(public), p.pin())?;
                Trustee::new(&repo, p)?.sign1(number(q)?, &m, true)?
            };
            write(out, &r.encode())
        }
        ["prepare", public, key, q, msg, out, rest @ ..] => {
            if rest.len() % 2 != 0 {
                return Err("message/receipt pairs");
            };
            let repo = Repository::open(path(public), pin(key)?)?;
            let q = number(q)?;
            let p = repo.parameters();
            if rest.len() > 4 * p.n as usize {
                return Err("batch limit");
            };
            let m = read(msg, schbs_r2::MAX_MESSAGE)?;
            let mut rs = Vec::new();
            for pair in rest.as_chunks::<2>().0 {
                rs.push((
                    read(pair[0], schbs_r2::MAX_MESSAGE)?,
                    Receipt::parse(&read(pair[1], 32 * (p.receipt.p() + 1) + 8)?, p, q)?,
                ));
            }
            let refs: Vec<_> = rs.iter().map(|(m, r)| (m.as_slice(), r)).collect();
            let c = prepare(&repo, q, &m, &refs)?;
            write(out, &c.encode())
        }
        [
            mode @ ("sign2" | "sign2-light" | "sign2-compact"),
            public,
            private,
            ctx,
            out,
            "--approve",
        ] => {
            let p = Provision::open(path(private))?;
            let bytes = read(ctx, 3 << 20)?;
            let o = if *mode != "sign2" {
                let view = if *mode == "sign2-compact" {
                    p.compact_view(path(public))?
                } else {
                    TrusteeView::open(path(public), p.pin())?
                };
                let c = Context::parse(&bytes, view.parameters())?;
                Trustee::new(&view, p)?.sign2(&c, true)?
            } else {
                let repo = Repository::open(path(public), p.pin())?;
                let c = Context::parse(&bytes, repo.parameters())?;
                Trustee::new(&repo, p)?.sign2(&c, true)?
            };
            write(out, &o.encode())
        }
        ["combine", public, key, ctx, out, rest @ ..] => {
            let repo = Repository::open(path(public), pin(key)?)?;
            let p = repo.parameters();
            if rest.len() > 2 * p.n as usize {
                return Err("batch limit");
            };
            let c = Context::parse(&read(ctx, 3 << 20)?, p)?;
            let mut openings = Vec::new();
            for f in rest {
                openings.push(Opening::parse(&read(f, 1 << 20)?, p, c.leaf())?)
            }
            let sig = combine(&repo, &c, &openings)?;
            write(out, &sig)
        }
        [
            mode @ ("resident-trustee" | "resident-trustee-compact"),
            public,
            private,
            "--trusted-local-benchmark",
        ] => {
            let p = Provision::open(path(private))?;
            let view = if *mode == "resident-trustee-compact" {
                p.compact_view(path(public))?
            } else {
                TrusteeView::open(path(public), p.pin())?
            };
            let t = Trustee::new(&view, p)?;
            schbs_core::resident::serve(|a| match a {
                ["sign1", q, msg, out, "--approve"] => write(
                    out,
                    &t.sign1(number(q)?, &read(msg, schbs_r2::MAX_MESSAGE)?, true)?
                        .encode(),
                ),
                ["sign2", ctx, out, "--approve"] => {
                    let c = Context::parse(&read(ctx, 3 << 20)?, view.parameters())?;
                    write(out, &t.sign2(&c, true)?.encode())
                }
                _ => Err("trustee command"),
            })
        }
        [
            mode @ ("resident-combiner" | "resident-combiner-reverify"),
            public,
            key,
        ] => {
            let repo = Repository::open(path(public), pin(key)?)?;
            let mut cached = None::<schbs_r2::VerifiedContext>;
            schbs_core::resident::serve(|a| match a {
                ["prepare", q, msg, out, rest @ ..] => {
                    cached = None;
                    let p = repo.parameters();
                    if rest.len() % 2 != 0 || rest.len() > 4 * p.n as usize {
                        return Err("receipt batch limit");
                    }
                    let q = number(q)?;
                    let m = read(msg, schbs_r2::MAX_MESSAGE)?;
                    let mut rs = Vec::new();
                    for pair in rest.as_chunks::<2>().0 {
                        rs.push((
                            read(pair[0], schbs_r2::MAX_MESSAGE)?,
                            Receipt::parse(&read(pair[1], 32 * (p.receipt.p() + 1) + 8)?, p, q)?,
                        ));
                    }
                    let refs: Vec<_> = rs.iter().map(|(m, r)| (m.as_slice(), r)).collect();
                    let v = schbs_r2::protocol::prepare_verified(&repo, q, &m, &refs)?;
                    write(out, &v.context().encode())?;
                    cached = Some(v);
                    Ok(())
                }
                ["combine", ctx, out, rest @ ..] => {
                    let v = cached.take().ok_or("no prepared context")?;
                    let p = repo.parameters();
                    if rest.len() > 2 * p.n as usize {
                        return Err("batch limit");
                    }
                    let bytes = read(ctx, 3 << 20)?;
                    if bytes != v.context().encode() {
                        return Err("prepared context mismatch");
                    }
                    let mut openings = Vec::new();
                    for f in rest {
                        openings.push(Opening::parse(&read(f, 1 << 20)?, p, v.context().leaf())?);
                    }
                    let sig = if *mode == "resident-combiner-reverify" {
                        combine(&repo, v.context(), &openings)?
                    } else {
                        schbs_r2::protocol::combine_verified(&repo, &v, &openings)?
                    };
                    write(out, &sig)
                }
                _ => {
                    cached = None;
                    Err("combiner command")
                }
            })
        }
        ["verify", pk, msg, sig] => {
            let pk = lms::PublicKey::parse(&read(pk, 56)?)?;
            let m = read(msg, schbs_r2::MAX_MESSAGE)?;
            let s = read(sig, pk.profile.sig_len())?;
            if lms::verify(&pk, &m, &s) {
                println!("Valid native LMS signature");
                Ok(())
            } else {
                Err("invalid LMS signature")
            }
        }
        _ => Err(
            "usage: dealer ROOT N T R F H W WREC WORKERS | sign1 PUBLIC PRIVATE Q MSG OUT --approve | prepare PUBLIC PIN Q MSG OUT [MSG RECEIPT]... | sign2 PUBLIC PRIVATE CONTEXT OUT --approve | combine PUBLIC PIN CONTEXT OUT [OPENING]... | verify PK MSG SIGNATURE",
        ),
    }
}
fn main() {
    if let Err(e) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("Rejected: {e}");
        std::process::exit(1)
    }
}
