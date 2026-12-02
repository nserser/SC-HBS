//! Local role-separated CLI. Approval is an explicit trusted operator action, not an RPC flag.
use schbs_coded::{
    Opening, Parameters, Provision, Repository, Trustee, TrusteeView, combine, dealer,
};
use schbs_core::{
    Hash, Result,
    lms::{self, Lms, Ots},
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

        ["dealer", root, n, t, f, h, w, workers] => {
            let p = Parameters {
                n: small(n)?,
                t: small(t)?,
                f: small(f)?,
                native: Lms::new(u8::try_from(number(h)?).map_err(|_| "height")?, ots(w)?)?,
            };
            println!(
                "Trusted manifest pin: {}",
                hex(&dealer(path(root), p, number(workers)? as usize)?)
            );
            Ok(())
        }
        [
            mode @ ("sign" | "sign-light" | "sign-compact"),
            public,
            private,
            q,
            msg,
            out,
            "--approve",
        ] => {
            let p = Provision::open(path(private))?;
            let m = read(msg, schbs_coded::MAX_MESSAGE)?;
            if *mode != "sign" {
                let view = if *mode == "sign-compact" {
                    p.compact_view(path(public))?
                } else {
                    TrusteeView::open(path(public), p.pin())?
                };
                write(
                    out,
                    &Trustee::new(&view, p)?.sign(number(q)?, &m, true)?.encode(),
                )
            } else {
                let repo = Repository::open(path(public), p.pin())?;
                write(
                    out,
                    &Trustee::new(&repo, p)?.sign(number(q)?, &m, true)?.encode(),
                )
            }
        }
        [
            mode @ ("combine" | "combine-direct" | "combine-sequential"),
            public,
            key,
            q,
            msg,
            out,
            rest @ ..,
        ] => {
            let repo = Repository::open(path(public), pin(key)?)?;
            let p = repo.parameters();
            if rest.len() > 2 * p.n as usize {
                return Err("batch limit");
            };
            let q = number(q)?;
            let m = read(msg, schbs_coded::MAX_MESSAGE)?;
            let mut opens = Vec::new();
            for f in rest {
                if let Ok(bytes) = read(f, p.opening_len())
                    && let Ok(o) = Opening::parse(&bytes, p, q)
                {
                    opens.push(o);
                }
            }
            let sig = if *mode == "combine-sequential" {
                schbs_coded::protocol::combine_with_workers(&repo, q, &m, &opens, true, 1)?
            } else {
                combine(&repo, q, &m, &opens, *mode == "combine")?
            };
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
                ["sign", q, msg, out, "--approve"] => write(
                    out,
                    &t.sign(number(q)?, &read(msg, schbs_coded::MAX_MESSAGE)?, true)?
                        .encode(),
                ),
                _ => Err("trustee command"),
            })
        }
        ["resident-combiner", public, key] => {
            let repo = Repository::open(path(public), pin(key)?)?;
            schbs_core::resident::serve(|a| match a {
                [
                    mode @ ("combine" | "combine-direct" | "combine-sequential"),
                    q,
                    msg,
                    out,
                    rest @ ..,
                ] => {
                    let p = repo.parameters();
                    if rest.len() > 2 * p.n as usize {
                        return Err("batch limit");
                    }
                    let q = number(q)?;
                    let m = read(msg, schbs_coded::MAX_MESSAGE)?;
                    let opens: Vec<_> = rest
                        .iter()
                        .filter_map(|f| {
                            read(f, p.opening_len())
                                .ok()
                                .and_then(|b| Opening::parse(&b, p, q).ok())
                        })
                        .collect();
                    let sig = if *mode == "combine-sequential" {
                        schbs_coded::protocol::combine_with_workers(&repo, q, &m, &opens, true, 1)?
                    } else {
                        combine(&repo, q, &m, &opens, *mode == "combine")?
                    };
                    write(out, &sig)
                }
                _ => Err("combiner command"),
            })
        }
        ["verify", pk, msg, sig] => {
            let pk = lms::PublicKey::parse(&read(pk, 56)?)?;
            let m = read(msg, schbs_coded::MAX_MESSAGE)?;
            let s = read(sig, pk.profile.sig_len())?;
            if lms::verify(&pk, &m, &s) {
                println!("Valid native LMS signature");
                Ok(())
            } else {
                Err("invalid LMS signature")
            }
        }
        _ => Err(
            "usage: dealer ROOT N T F H W WORKERS | sign PUBLIC PRIVATE Q MSG OUT --approve | combine PUBLIC PIN Q MSG OUT [OPENING]... | combine-direct same | combine-sequential same | verify PK MSG SIGNATURE",
        ),
    }
}
fn main() {
    if let Err(e) = run(&std::env::args().skip(1).collect::<Vec<_>>()) {
        eprintln!("Rejected: {e}");
        std::process::exit(1)
    }
}
