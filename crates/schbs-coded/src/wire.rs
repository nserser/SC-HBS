use schbs_core::{Hash, Result};
pub(crate) struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}
impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.p.checked_add(n).ok_or("overflow")?;
        let x = self.b.get(self.p..end).ok_or("truncated")?;
        self.p = end;
        Ok(x)
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn hash(&mut self) -> Result<Hash> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    pub fn finish(self) -> Result<()> {
        if self.p == self.b.len() {
            Ok(())
        } else {
            Err("trailing bytes")
        }
    }
}
pub(crate) fn put(b: &mut Vec<u8>, n: u32) {
    b.extend_from_slice(&n.to_be_bytes())
}
pub(crate) fn hashes(b: &mut Vec<u8>, xs: &[Hash]) {
    for x in xs {
        b.extend_from_slice(x)
    }
}
pub(crate) fn read_hashes(r: &mut Reader<'_>, n: usize) -> Result<Vec<Hash>> {
    (0..n).map(|_| r.hash()).collect()
}
pub(crate) fn read_exact_file(path: &std::path::Path, n: usize) -> Result<Vec<u8>> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|_| "open file")?;
    let mut b = Vec::with_capacity(n);
    f.take(n as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| "read file")?;
    if b.len() != n {
        Err("file length")
    } else {
        Ok(b)
    }
}
