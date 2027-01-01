//! LOCAL-ONLY stand-in for subtle.
pub struct Choice(u8);
impl From<Choice> for bool { fn from(c: Choice) -> bool { c.0 == 1 } }
pub trait ConstantTimeEq { fn ct_eq(&self, other: &Self) -> Choice; }
impl ConstantTimeEq for [u8; 32] { fn ct_eq(&self, o: &Self) -> Choice { Choice((self == o) as u8) } }
