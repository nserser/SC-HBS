//! OpenSSL 3 EVP SHA-256. Per-thread contexts; only public addresses cached.
use crate::Hash;
use std::{
    cell::RefCell,
    ffi::{c_char, c_int, c_void},
    ptr::{NonNull, null, null_mut},
    sync::OnceLock,
};
#[link(name = "crypto")]
unsafe extern "C" {
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(p: *mut c_void);
    fn EVP_sha256() -> *const c_void;
    fn EVP_MD_fetch(
        libctx: *mut c_void,
        name: *const c_char,
        properties: *const c_char,
    ) -> *mut c_void;
    fn EVP_MD_free(md: *mut c_void);
    fn EVP_MD_CTX_copy_ex(out: *mut c_void, input: *const c_void) -> c_int;
    fn EVP_DigestInit_ex(p: *mut c_void, md: *const c_void, engine: *mut c_void) -> c_int;
    fn EVP_DigestUpdate(p: *mut c_void, data: *const c_void, n: usize) -> c_int;
    fn EVP_DigestFinal_ex(p: *mut c_void, out: *mut u8, len: *mut u32) -> c_int;
    fn getrandom(buf: *mut c_void, n: usize, flags: u32) -> isize;
    fn OPENSSL_cleanse(p: *mut c_void, n: usize);
    fn CRYPTO_memcmp(a: *const c_void, b: *const c_void, n: usize) -> c_int;
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Backend {
    Legacy,
    Fetched,
    Prefix,
}
pub fn backend() -> Backend {
    static MODE: OnceLock<Backend> = OnceLock::new();
    *MODE.get_or_init(|| match std::env::var("SCHBS_HASH_BACKEND").as_deref() {
        Ok("legacy") => Backend::Legacy,
        Ok("fetched") => Backend::Fetched,
        Ok("prefix") | Err(std::env::VarError::NotPresent) => Backend::Prefix,
        _ => panic!("invalid SCHBS_HASH_BACKEND (legacy/fetched/prefix)"),
    })
}
struct Ctx(NonNull<c_void>);
impl Ctx {
    fn new() -> Self {
        Self(NonNull::new(unsafe { EVP_MD_CTX_new() }).expect("EVP allocation failed"))
    }
    fn init(&self, md: *const c_void) {
        assert_eq!(
            unsafe { EVP_DigestInit_ex(self.0.as_ptr(), md, null_mut()) },
            1,
            "EVP init"
        );
    }
    fn update(&self, s: &[u8]) {
        if !s.is_empty() {
            assert_eq!(
                unsafe { EVP_DigestUpdate(self.0.as_ptr(), s.as_ptr().cast(), s.len()) },
                1,
                "EVP update"
            );
        }
    }
    fn copy_from(&self, src: &Self) {
        assert_eq!(
            unsafe { EVP_MD_CTX_copy_ex(self.0.as_ptr(), src.0.as_ptr()) },
            1,
            "EVP copy"
        );
    }
    fn finish(&self) -> Hash {
        let mut out = [0; 32];
        let mut n = 0;
        assert_eq!(
            unsafe { EVP_DigestFinal_ex(self.0.as_ptr(), out.as_mut_ptr(), &mut n) },
            1,
            "EVP final"
        );
        assert_eq!(n, 32);
        out
    }
}
impl Drop for Ctx {
    fn drop(&mut self) {
        unsafe { EVP_MD_CTX_free(self.0.as_ptr()) }
    }
}
struct Md(NonNull<c_void>);
impl Md {
    fn new() -> Self {
        Self(
            NonNull::new(unsafe { EVP_MD_fetch(null_mut(), c"SHA256".as_ptr(), null()) })
                .expect("EVP SHA256 fetch failed"),
        )
    }
}
impl Drop for Md {
    fn drop(&mut self) {
        unsafe { EVP_MD_free(self.0.as_ptr()) }
    }
}
struct Scratch {
    ctx: Ctx,
    cache: [Option<([u8; 64], Ctx)>; 32],
    md: Option<Md>,
}
impl Scratch {
    fn new() -> Self {
        Self {
            ctx: Ctx::new(),
            cache: std::array::from_fn(|_| None),
            md: if backend() == Backend::Legacy {
                None
            } else {
                Some(Md::new())
            },
        }
    }
    fn algorithm(&self) -> *const c_void {
        self.md
            .as_ref()
            .map_or_else(|| unsafe { EVP_sha256() }, |m| m.0.as_ptr())
    }
    fn hash(&self, parts: &[&[u8]]) -> Hash {
        self.ctx.init(self.algorithm());
        for s in parts {
            self.ctx.update(s)
        }
        self.ctx.finish()
    }
}
thread_local! {static CTX:RefCell<Scratch>=RefCell::new(Scratch::new());}
/// Fail closed on any library failure; no partial hash output returned.
pub fn sha256(parts: &[&[u8]]) -> Hash {
    CTX.with(|c| c.borrow().hash(parts))
}
/// Exactly 64 public bytes, never a secret prefix. Owned by one worker.
pub struct PublicPrefix {
    bytes: [u8; 64],
    ctx: Option<Ctx>,
}
impl PublicPrefix {
    pub fn new(bytes: [u8; 64]) -> Self {
        let ctx = if backend() == Backend::Prefix {
            Some(CTX.with(|c| {
                let c = c.borrow();
                let p = Ctx::new();
                p.init(c.algorithm());
                p.update(&bytes);
                p
            }))
        } else {
            None
        };
        Self { bytes, ctx }
    }
    pub fn hash(&self, suffix: &[u8]) -> Hash {
        CTX.with(|c| {
            let c = c.borrow();
            if let Some(p) = &self.ctx {
                c.ctx.copy_from(p);
                c.ctx.update(suffix);
                c.ctx.finish()
            } else {
                c.hash(&[&self.bytes, suffix])
            }
        })
    }
    /// Independent jobs in input order. EVP scalar dispatch, not SIMD or hash concatenation.
    pub fn hash_batch(&self, suffixes: &[&[u8]], out: &mut [Hash]) {
        assert_eq!(suffixes.len(), out.len());
        CTX.with(|c| {
            let c = c.borrow();
            for (s, o) in suffixes.iter().zip(out) {
                *o = if let Some(p) = &self.ctx {
                    c.ctx.copy_from(p);
                    c.ctx.update(s);
                    c.ctx.finish()
                } else {
                    c.hash(&[&self.bytes, s])
                }
            }
        });
    }
}
/// Bounded public-prefix cache, one slot per domain (collisions checked against all 64 bytes).
pub fn sha256_public_prefix(prefix: &[u8; 64], suffix: &[&[u8]]) -> Hash {
    CTX.with(|c| {
        let mut c = c.borrow_mut();
        if backend() != Backend::Prefix || suffix.iter().map(|s| s.len()).sum::<usize>() > 512 {
            c.ctx.init(c.algorithm());
            c.ctx.update(prefix);
            for s in suffix {
                c.ctx.update(s)
            }
            return c.ctx.finish();
        }
        let slot = (prefix[23] as usize) & 31;
        if c.cache[slot].as_ref().is_none_or(|(key, _)| key != prefix) {
            let p = c.cache[slot]
                .take()
                .map(|(_, ctx)| ctx)
                .unwrap_or_else(Ctx::new);
            p.init(c.algorithm());
            p.update(prefix);
            c.cache[slot] = Some((*prefix, p));
        }
        c.ctx.copy_from(&c.cache[slot].as_ref().unwrap().1);
        for s in suffix {
            c.ctx.update(s)
        }
        c.ctx.finish()
    })
}
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && unsafe { CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) } == 0
}
pub fn cleanse(b: &mut [u8]) {
    unsafe { OPENSSL_cleanse(b.as_mut_ptr().cast(), b.len()) }
}
/// Linux getrandom(2), blocking until initialized. No deterministic fallback.
pub struct OsRandom(());
impl OsRandom {
    pub fn new() -> std::io::Result<Self> {
        let mut r = Self(());
        let mut probe = [0];
        r.fill(&mut probe)?;
        cleanse(&mut probe);
        Ok(r)
    }
    pub fn fill(&mut self, mut b: &mut [u8]) -> std::io::Result<()> {
        while !b.is_empty() {
            let n = unsafe { getrandom(b.as_mut_ptr().cast(), b.len(), 0) };
            if n < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "getrandom returned zero",
                ));
            }
            b = &mut b[n as usize..];
        }
        Ok(())
    }
}
/// A non-Copy secret buffer. Cleansing is best-effort, not a complete erasure guarantee.
pub struct Secret32(Hash);
impl Secret32 {
    pub fn random(r: &mut OsRandom) -> std::io::Result<Self> {
        let mut s = Self([0; 32]);
        r.fill(&mut s.0)?;
        Ok(s)
    }
    pub fn bytes(&self) -> &Hash {
        &self.0
    }
}
impl Drop for Secret32 {
    fn drop(&mut self) {
        cleanse(&mut self.0)
    }
}
