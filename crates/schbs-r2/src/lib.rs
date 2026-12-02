//! R2 research implementation, v0.35 Section 6. Trusted provisioning, no rollback protection.
#![deny(unsafe_op_in_unsafe_fn)]
use schbs_core::{
    Hash, Result,
    domains::{Domain, Namespace},
    lms::{Lms, Ots},
    params::{Config, Profile},
};
pub mod protocol;
pub mod repository;
pub mod state;
mod wire;
pub use protocol::{
    Context, Opening, Receipt, Trustee, VerifiedContext, check_receipt, combine, prepare,
};
pub use repository::{Provision, Repository, TrusteeView, dealer};
pub const MAX_MESSAGE: usize = 1 << 20;
#[derive(Clone, Copy, Debug)]
pub struct Parameters {
    pub n: u16,
    pub t: u16,
    pub r: u16,
    pub f: u16,
    pub native: Lms,
    pub receipt: Ots,
}
impl Parameters {
    pub fn validate(self) -> Result<Self> {
        Config {
            profile: Profile::R2,
            n: self.n,
            t: self.t,
            r: self.r,
            f: self.f,
            native: self.native,
        }
        .validate()?;
        if self.n > 128 || self.r < 2 || ![5, 10].contains(&self.native.h()) {
            return Err("implementation profile limits");
        }
        Ok(self)
    }
    pub fn cells(self) -> usize {
        self.native.ots().p() * self.native.ots().b() as usize
    }
    pub fn cap(self) -> u32 {
        self.native.leaves()
    }
    pub fn check(self, i: u32, q: u32) -> Result<()> {
        if i == 0 || i > self.n as u32 || q >= self.cap() {
            Err("identity or leaf")
        } else {
            Ok(())
        }
    }
}
fn h(ns: &Namespace, d: Domain, ix: &[u32], x: &[u8]) -> Hash {
    ns.hash(d, ix, x).expect("validated internal hash domain")
}
fn message(m: &[u8]) -> Result<()> {
    if m.len() > MAX_MESSAGE {
        Err("message limit")
    } else {
        Ok(())
    }
}
