//! Pilot harness: same Rust SHA256 backend, same workload, one worker. Baselines in memory;
//! our schemes use their existing disk repositories. Do not rank as a matched systems benchmark.
use schbs_baselines::*;
use schbs_core::{
    Result,
    lms::{Lms, Ots},
};
use std::{fs, path::Path, time::Instant};
fn members(j: u64, n: usize) -> impl Iterator<Item = usize> {
    (0..n).filter(move |&i| j & (1 << i) != 0)
}
fn run() -> Result<()> {
    let a = std::env::args().collect::<Vec<_>>();
    if a.len() != 8 {
        return Err("usage: schbs-baselines SCHEME N T F HEIGHT OUTPUT_DIR TRIALS");
    }
    let scheme = &a[1];
    let parse = |i: usize| a[i].parse::<usize>().map_err(|_| "integer");
    let n = parse(2)?;
    let t = parse(3)?;
    let f = parse(4)?;
    let h = parse(5)?;
    let c = Config {
        n,
        t,
        f,
        native: Lms::new(h.try_into().map_err(|_| "height")?, Ots::W4)?,
    }
    .check()?;
    let out = Path::new(&a[6]);
    let trials = parse(7)?;
    if trials == 0 || trials > c.cap() || trials > 32 {
        return Err("trials");
    };
    fs::create_dir(out).map_err(|_| "fresh output")?;
    let root = out.join("private-disposable");
    let msg = |q: usize| format!("SC-HBS matched baseline pilot message {q:08}").into_bytes();
    let st = Instant::now();
    println!(
        "scheme,n,t,f,height,leaf,quorum,setup_ms,phase1_ms,prepare_ms,phase2_ms,combine_ms,verify_ms,public_bytes,private_crypto_bytes,response_bytes,signature_bytes"
    );
    macro_rules! result {
        ($q:expr,$j:expr,$setup:expr,$a:expr,$b:expr,$d:expr,$e:expr,$pub:expr,$priv:expr,$resp:expr,$key:expr,$sig:expr) => {{
            let sig = $sig;
            let key = $key;
            let st = Instant::now();
            assert!(schbs_core::lms::verify(
                &schbs_core::lms::PublicKey::parse(&key)?,
                &msg($q),
                &sig
            ));
            let ver = st.elapsed().as_secs_f64() * 1000.;
            fs::write(out.join(format!("{:03}.pk", $q)), key).map_err(|_| "write")?;
            fs::write(out.join(format!("{:03}.msg", $q)), msg($q)).map_err(|_| "write")?;
            fs::write(out.join(format!("{:03}.sig", $q)), &sig).map_err(|_| "write")?;
            println!(
                "{scheme},{n},{t},{f},{h},{},{},{:.6},{:.6},{:.6},{:.6},{:.6},{:.6},{},{},{},{}",
                $q,
                $j,
                $setup,
                $a,
                $b,
                $d,
                $e,
                ver,
                $pub,
                $priv,
                $resp,
                sig.len()
            );
        }};
    }
    let ms = |s: Instant| s.elapsed().as_secs_f64() * 1000.;
    match scheme.as_str() {
        "haystack" | "haystack-designated" => {
            let (p, ts) = hay_deal(c, &root, scheme == "haystack-designated")?;
            let setup = ms(st);
            for q in 0..trials {
                let m = msg(q);
                let j = p.coalition(q);
                let st = Instant::now();
                let first = members(j, n)
                    .map(|i| ts[i].first(q, &m, true))
                    .collect::<Result<Vec<_>>>()?;
                let a = ms(st);
                let st = Instant::now();
                let (r, ch) = p.prepare(q, &first)?;
                let b = ms(st);
                let st = Instant::now();
                let second = members(j, n)
                    .enumerate()
                    .map(|(k, i)| ts[i].second(q, &r, &ch[k]))
                    .collect::<Result<Vec<_>>>()?;
                let d = ms(st);
                let st = Instant::now();
                let sig = p.combine(q, &m, &r, &second)?;
                let e = ms(st);
                result!(
                    q,
                    j,
                    setup,
                    a,
                    b,
                    d,
                    e,
                    p.bytes(),
                    p.private_bytes(),
                    (first
                        .iter()
                        .chain(&second)
                        .map(|x| x.words.len() * 32)
                        .sum::<usize>()),
                    p.key.encode(),
                    sig
                )
            }
        }
        "aspen" => {
            let (p, ts) = aspen_deal(c, &root)?;
            let setup = ms(st);
            for q in 0..trials {
                let j = quorum_for(c, q);
                let m = msg(q);
                let st = Instant::now();
                let s = members(j, n)
                    .map(|i| ts[i].sign(q, &m, j, true))
                    .collect::<Result<Vec<_>>>()?;
                let a = ms(st);
                let st = Instant::now();
                let sig = p.combine(q, &m, j, &s)?;
                let e = ms(st);
                result!(
                    q,
                    j,
                    setup,
                    a,
                    0.,
                    0.,
                    e,
                    p.bytes(),
                    p.private_bytes(),
                    s.iter().map(|x| x.words.len() * 32).sum::<usize>(),
                    p.tree.key.encode(),
                    sig
                )
            }
        }
        "prawns" | "prawns-indexed" => {
            let (p, ts) = if scheme == "prawns-indexed" {
                prawns_deal_indexed(c, &root)?
            } else {
                prawns_deal(c, &root)?
            };
            let setup = ms(st);
            for q in 0..trials {
                let j = quorum_for(c, q);
                let m = msg(q);
                let st = Instant::now();
                let s = members(j, n)
                    .map(|i| ts[i].sign(q, &m, j, true))
                    .collect::<Result<Vec<_>>>()?;
                let a = ms(st);
                let st = Instant::now();
                let sig = p.combine(q, &m, j, &s)?;
                let e = ms(st);
                result!(
                    q,
                    j,
                    setup,
                    a,
                    0.,
                    0.,
                    e,
                    p.bytes(),
                    p.private_bytes(),
                    s.iter().map(|x| x.words.len() * 32).sum::<usize>(),
                    p.tree.key.encode(),
                    sig
                )
            }
        }
        "coded" => {
            let pin = schbs_coded::dealer(
                &root,
                schbs_coded::Parameters {
                    n: n as u16,
                    t: t as u16,
                    f: f as u16,
                    native: c.native,
                },
                1,
            )?;
            let setup = ms(st);
            let p = schbs_coded::Repository::open(&root.join("public"), pin)?;
            let ts = (0..n)
                .map(|i| {
                    schbs_coded::Trustee::new(
                        &p,
                        schbs_coded::Provision::open(
                            &root.join("private").join((i + 1).to_string()),
                        )?,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let bytes = fs::read_dir(root.join("public"))
                .map_err(|_| "public directory")?
                .map(|x| x.unwrap().metadata().unwrap().len())
                .sum::<u64>();
            for q in 0..trials {
                let j = quorum_for(c, q);
                let m = msg(q);
                let st = Instant::now();
                let s = members(j, n)
                    .map(|i| ts[i].sign(q as u32, &m, true))
                    .collect::<Result<Vec<_>>>()?;
                let a = ms(st);
                let st = Instant::now();
                let sig =
                    schbs_coded::protocol::combine_with_workers(&p, q as u32, &m, &s, true, 1)?;
                let e = ms(st);
                result!(
                    q,
                    j,
                    setup,
                    a,
                    0.,
                    0.,
                    e,
                    bytes,
                    32 * n,
                    s.iter().map(|x| x.encode().len()).sum::<usize>(),
                    p.public_key().encode(),
                    sig
                )
            }
        }
        "r2" => {
            let pin = schbs_r2::dealer(
                &root,
                schbs_r2::Parameters {
                    n: n as u16,
                    t: t as u16,
                    r: t as u16,
                    f: f as u16,
                    native: c.native,
                    receipt: Ots::W4,
                },
                1,
            )?;
            let setup = ms(st);
            let p = schbs_r2::Repository::open(&root.join("public"), pin)?;
            let ts = (0..n)
                .map(|i| {
                    schbs_r2::Trustee::new(
                        &p,
                        schbs_r2::Provision::open(&root.join("private").join((i + 1).to_string()))?,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let bytes = fs::read_dir(root.join("public"))
                .map_err(|_| "public directory")?
                .map(|x| x.unwrap().metadata().unwrap().len())
                .sum::<u64>();
            for q in 0..trials {
                let j = quorum_for(c, q);
                let m = msg(q);
                let st = Instant::now();
                let first = members(j, n)
                    .map(|i| ts[i].sign1(q as u32, &m, true))
                    .collect::<Result<Vec<_>>>()?;
                let a = ms(st);
                let st = Instant::now();
                let records = first.iter().map(|x| (m.as_slice(), x)).collect::<Vec<_>>();
                let ctx = schbs_r2::prepare(&p, q as u32, &m, &records)?;
                let b = ms(st);
                let st = Instant::now();
                let s = members(j, n)
                    .map(|i| ts[i].sign2(&ctx, true))
                    .collect::<Result<Vec<_>>>()?;
                let d = ms(st);
                let st = Instant::now();
                let sig = schbs_r2::combine(&p, &ctx, &s)?;
                let e = ms(st);
                result!(
                    q,
                    j,
                    setup,
                    a,
                    b,
                    d,
                    e,
                    bytes,
                    32 * n,
                    first.iter().map(|x| x.encode().len()).sum::<usize>()
                        + s.iter().map(|x| x.encode().len()).sum::<usize>(),
                    p.public_key().encode(),
                    sig
                )
            }
        }
        "native" => {
            if trials != 1 {
                return Err("native single trial per setup");
            };
            let (sig, key, setup, sign) = native_trial(c, &root, &msg(0), 0)?;
            result!(
                0,
                0,
                setup * 1000.,
                sign * 1000.,
                0.,
                0.,
                0.,
                56,
                32,
                0,
                key,
                sig
            )
        }
        _ => return Err("unknown scheme"),
    };
    fs::remove_dir_all(&root).map_err(|_| "cleanup")?;
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(1)
    }
}
