//! LOCAL-ONLY API-shaped stand-in for sha2 0.10: blanket `Digest` impl and a GenericArray-like output,
//! as in the real crate (type/name resolution only; never executed).
pub struct GenericArray<const N: usize>(pub [u8; N]);
impl From<GenericArray<32>> for [u8; 32] { fn from(o: GenericArray<32>) -> [u8; 32] { o.0 } }
pub trait Update { fn update(&mut self, data: &[u8]); }
pub trait FixedOutput { fn finalize_fixed(self) -> GenericArray<32>; }
pub trait Digest: Sized {
    fn new() -> Self;
    fn update(&mut self, data: impl AsRef<[u8]>);
    fn finalize(self) -> GenericArray<32>;
    fn digest(data: impl AsRef<[u8]>) -> GenericArray<32> { let mut h = Self::new(); Digest::update(&mut h, data); h.finalize() }
}
impl<D: Update + FixedOutput + Default> Digest for D {
    fn new() -> Self { D::default() }
    fn update(&mut self, data: impl AsRef<[u8]>) { Update::update(self, data.as_ref()) }
    fn finalize(self) -> GenericArray<32> { self.finalize_fixed() }
}
#[derive(Default)]
pub struct Sha256 { acc: u8 }
impl Update for Sha256 { fn update(&mut self, data: &[u8]) { for b in data { self.acc ^= *b; } } }
impl FixedOutput for Sha256 { fn finalize_fixed(self) -> GenericArray<32> { GenericArray([self.acc; 32]) } }
