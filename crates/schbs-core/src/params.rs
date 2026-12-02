use crate::{Result, lms::Lms};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Coded,
    R2,
}
#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub profile: Profile,
    pub n: u16,
    pub t: u16,
    pub r: u16,
    pub f: u16,
    pub native: Lms,
}
impl Config {
    pub fn validate(self) -> Result<Self> {
        let (n, t, r, f) = (self.n as u32, self.t as u32, self.r as u32, self.f as u32);
        if n < 2 || t < 2 || t > n || f >= t || 2 * t <= n + f || t > n - f {
            return Err("threshold conditions");
        };
        match self.profile {
            Profile::Coded => {
                if n >= 512 || f > t - 2 || r != 0 {
                    return Err("coded conditions");
                }
            }
            Profile::R2 => {
                if r <= f || r > n - f || r + t <= n + f {
                    return Err("R2 conditions");
                }
            }
        };
        Ok(self)
    }
    pub fn k(self) -> Result<u32> {
        self.validate()?;
        if self.profile != Profile::R2 {
            return Err("not R2");
        }
        Ok(self.r as u32 / (self.r as u32 + self.t as u32 - self.n as u32 - self.f as u32))
    }
}
