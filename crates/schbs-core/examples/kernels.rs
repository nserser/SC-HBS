use schbs_core::{
    bch,
    field::{F9, F256, Field, weights},
    hash::sha256,
    sharing::{Rows, direct, fused},
};
use std::{hint::black_box, time::Instant};
fn main() {
    let a = F256::from_bytes(sha256(&[b"public a"]));
    let b = F256::from_bytes(sha256(&[b"public b"]));
    println!("PCLMULQDQ detected: {}", F256::acceleration());
    for k in 0..3 {
        let n = 200000;
        for portable in [true, false] {
            let t = Instant::now();
            let mut x = a;
            for _ in 0..n {
                x = if portable {
                    black_box(x).mul_portable(black_box(b))
                } else {
                    black_box(x).mul(black_box(b))
                }
            }
            black_box(x);
            println!(
                "GF256 trial={} backend={} n={} ns_per_mul={:.1}",
                k,
                if portable { "portable" } else { "dispatch" },
                n,
                t.elapsed().as_nanos() as f64 / n as f64
            );
        }
    }
    let g = bch::directions();
    let xs: Vec<_> = (1..=30).map(|i| F9::new(i).unwrap()).collect();
    let w = weights(&xs, F9::ZERO).unwrap();
    let rows: Vec<_> = (0..30)
        .map(|i| Rows {
            data: (0..29)
                .map(|k| F9::new((i * 57 + k * 29) % 512).unwrap())
                .collect(),
            masks: (0..490)
                .map(|k| F9::new((i * 11 + k * 83) % 512).unwrap())
                .collect(),
        })
        .collect();
    assert_eq!(
        direct(&rows, &g, &w, &xs).unwrap(),
        fused(&rows, &g, &w, &xs).unwrap()
    );
    for k in 0..3 {
        for fusion in [false, true] {
            let n = 100;
            let t = Instant::now();
            for _ in 0..n {
                let y = if fusion {
                    fused(black_box(&rows), &g, &w, &xs)
                } else {
                    direct(black_box(&rows), &g, &w, &xs)
                };
                black_box(y.unwrap());
            }
            println!(
                "coded trial={} backend={} n={} us_per_chain={:.2}",
                k,
                if fusion { "fused" } else { "direct" },
                n,
                t.elapsed().as_micros() as f64 / n as f64
            );
        }
    }
}
