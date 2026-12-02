//! Pure authorization transitions ONLY. No persistence or secret release.
//! Caller must serialize, verify approval/gate, durably commit, and only then release.
use crate::{Hash, Result};
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct CodedState(pub Option<(u32, Hash)>);
impl CodedState {
    pub fn next(self, q: u32, d: Hash, capacity: u32, approved: bool) -> Result<Self> {
        if !approved || q >= capacity {
            return Err("not approved or invalid leaf");
        }
        if let Some((old, old_d)) = self.0
            && (q < old || (q == old && d != old_d))
        {
            return Err("conflicting authorization");
        }
        Ok(Self(Some((q, d))))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Default)]
pub struct R2State {
    pub first: Option<u32>,
    pub second: Option<u32>,
}
impl R2State {
    pub fn next_first(self, q: u32, capacity: u32, approved: bool) -> Result<Self> {
        if !approved || q >= capacity || self.first.is_some_and(|v| q <= v) {
            return Err("first authorization");
        };
        Ok(Self {
            first: Some(q),
            ..self
        })
    }
    pub fn next_second(
        self,
        q: u32,
        capacity: u32,
        approved: bool,
        gate_verified: bool,
    ) -> Result<Self> {
        if !approved || !gate_verified || q >= capacity || self.second.is_some_and(|v| q <= v) {
            return Err("second authorization");
        };
        Ok(Self {
            second: Some(q),
            ..self
        })
    }
}
