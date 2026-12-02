use crate::{Hash, Result, field::F9};
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        write!(s, "{x:02x}").unwrap()
    }
    s
}
pub fn unhex(s: &str) -> Result<Vec<u8>> {
    if !s.is_ascii() || !s.len().is_multiple_of(2) {
        return Err("hex length");
    };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "invalid hex"))
        .collect()
}
pub fn embed(b: &Hash) -> [F9; 29] {
    let mut out = [F9::new(0).unwrap(); 29];
    for (i, o) in out.iter_mut().enumerate() {
        let mut x = 0;
        for j in 0..9 {
            let k = i * 9 + j;
            x <<= 1;
            if k < 256 {
                x |= ((b[k / 8] >> (7 - k % 8)) & 1) as u16
            }
        }
        *o = F9::new(x).unwrap()
    }
    out
}
pub fn unembed(a: &[F9]) -> Result<Hash> {
    if a.len() != 29 {
        return Err("embedding length");
    }
    if a[28].value() & 31 != 0 {
        return Err("embedding padding");
    }
    let mut b = [0; 32];
    for k in 0..256 {
        b[k / 8] |= (((a[k / 9].value() >> (8 - k % 9)) & 1) as u8) << (7 - k % 8)
    }
    Ok(b)
}
pub fn pack9(a: &[F9]) -> Vec<u8> {
    let mut b = vec![0; (a.len() * 9).div_ceil(8)];
    for (i, x) in a.iter().enumerate() {
        for j in 0..9 {
            let k = i * 9 + j;
            b[k / 8] |= (((x.value() >> (8 - j)) & 1) as u8) << (7 - k % 8)
        }
    }
    b
}
pub fn unpack9(b: &[u8], n: usize) -> Result<Vec<F9>> {
    let bits = n.checked_mul(9).ok_or("size overflow")?;
    if b.len() != bits.div_ceil(8) {
        return Err("packed length");
    }
    if bits % 8 != 0 && b.last().unwrap() & ((1 << (8 - bits % 8)) - 1) != 0 {
        return Err("packed padding");
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let mut x = 0;
        for j in 0..9 {
            let k = i * 9 + j;
            x = (x << 1) | ((b[k / 8] >> (7 - k % 8)) & 1) as u16
        }
        out.push(F9::new(x)?)
    }
    Ok(out)
}
