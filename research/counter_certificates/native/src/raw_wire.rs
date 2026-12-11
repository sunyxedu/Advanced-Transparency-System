//! Experimental lossless wire syntax shared by raw backends. Decoding is
//! not authentication: pin a policy/checkpoint and run the detached verifier.
use crate::*;

const MAGIC: &[u8; 8] = b"ATSRAW01";
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WireError { Truncated, Tag, Length, Integer, Depth, Trailing, Allocation }
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RawWireMessage { History(RawHistoryProof), Latest(RawLatestProof), Extension(RawExtensionProof), Certificate(RawReplayCertificate),
    PerfectTranscript(Vec<RawPerfectEventTranscript>), SetChainTranscript(Vec<SetChainScheduledAppend>), CappedTranscript(Vec<CappedScheduledAppend>), TemporalTranscript(Vec<RawTemporalEventTranscript>) }

struct Reader<'a> { remaining: &'a [u8] }
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], WireError> {
        if count > self.remaining.len() { return Err(WireError::Truncated); }
        let (a, b) = self.remaining.split_at(count); self.remaining = b; Ok(a)
    }
}
trait Wire: Sized {
    const MIN: usize;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError>;
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError>;
}
macro_rules! integer {
    ($type:ty, $bytes:literal) => { impl Wire for $type {
        const MIN: usize = $bytes;
        fn put(&self, out: &mut Vec<u8>, _: u32) -> Result<(), WireError> { out.extend(self.to_be_bytes()); Ok(()) }
        fn get(input: &mut Reader<'_>, _: u32) -> Result<Self, WireError> { Ok(Self::from_be_bytes(input.take($bytes)?.try_into().unwrap())) }
    } };
}
integer!(u8, 1); integer!(u16, 2); integer!(u32, 4); integer!(u64, 8);
impl Wire for usize {
    const MIN: usize = 8;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { u64::try_from(*self).map_err(|_| WireError::Integer)?.put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Self::try_from(u64::get(input, depth)?).map_err(|_| WireError::Integer) }
}
impl<const N: usize> Wire for [u8; N] {
    const MIN: usize = N;
    fn put(&self, out: &mut Vec<u8>, _: u32) -> Result<(), WireError> { out.extend(self); Ok(()) }
    fn get(input: &mut Reader<'_>, _: u32) -> Result<Self, WireError> { Ok(input.take(N)?.try_into().unwrap()) }
}
impl Wire for [Hash; 2] {
    const MIN: usize = 64;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self[0].put(out, depth)?; self[1].put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok([Hash::get(input, depth)?, Hash::get(input, depth)?]) }
}
impl Wire for [u64; 4] {
    const MIN: usize = 32;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { for v in self { v.put(out, depth)?; } Ok(()) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { let mut a = [0; 4]; for v in &mut a { *v = u64::get(input, depth)?; } Ok(a) }
}
impl Wire for [Event; 2] {
    const MIN: usize = 128;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self[0].put(out, depth)?; self[1].put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok([Event::get(input, depth)?, Event::get(input, depth)?]) }
}
impl<T: Wire> Wire for Vec<T> {
    const MIN: usize = 8;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self.len().put(out, depth)?; for v in self { v.put(out, depth)?; } Ok(()) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        let count = usize::get(input, depth)?;
        if T::MIN == 0 || count > input.remaining.len() / T::MIN { return Err(WireError::Length); }
        let mut items = Vec::new(); items.try_reserve_exact(count).map_err(|_| WireError::Allocation)?;
        for _ in 0..count { items.push(T::get(input, depth)?); } Ok(items)
    }
}
impl<T: Wire> Wire for Option<T> {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self { None => 0u8.put(out, depth), Some(v) => { 1u8.put(out, depth)?; v.put(out, depth) } }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? { 0 => Ok(None), 1 => Ok(Some(T::get(input, depth)?)), _ => Err(WireError::Tag) }
    }
}
impl<A: Wire, B: Wire> Wire for (A, B) {
    const MIN: usize = A::MIN + B::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self.0.put(out, depth)?; self.1.put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok((A::get(input, depth)?, B::get(input, depth)?)) }
}
impl Wire for BucketSeed {
    const MIN: usize = 80;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self.encode().put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok(Self::decode(<[u8; 80]>::get(input, depth)?)) }
}
macro_rules! fields {
    ($type:ty { $($field:ident: $value:ty),+ $(,)? }) => { impl Wire for $type {
        const MIN: usize = 0 $(+ <$value as Wire>::MIN)+;
        fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { $(self.$field.put(out, depth)?;)+ Ok(()) }
        fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok(Self { $($field: <$value as Wire>::get(input, depth)?),+ }) }
    } };
}
macro_rules! choices {
    ($type:ty, $minimum:expr, { $($tag:literal => $variant:ident($value:ty)),+ $(,)? }) => { impl Wire for $type {
        const MIN: usize = $minimum;
        fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
            match self { $(Self::$variant(v) => { ($tag as u8).put(out, depth)?; v.put(out, depth) }),+ }
        }
        fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
            match u8::get(input, depth)? { $($tag => Ok(Self::$variant(<$value as Wire>::get(input, depth)?))),+, _ => Err(WireError::Tag) }
        }
    } };
}

#[path = "raw_wire_temporal.rs"]
mod temporal_encoding;

#[path = "raw_wire_fields.rs"]
mod encoding;
#[path = "raw_wire_perfect.rs"]
mod perfect_encoding;
#[path = "raw_wire_set_chain.rs"]
mod set_chain_encoding;
#[path = "raw_wire_capped.rs"]
mod capped_encoding;

/// Uncompressed typed encoding. It includes every proof field; policy keys and
/// query/checkpoint arguments are supplied separately as in detached verification.
pub fn encode_raw_message(message: &RawWireMessage) -> Result<Vec<u8>, WireError> {
    let mut bytes = MAGIC.to_vec(); message.put(&mut bytes, 0)?; Ok(bytes)
}
/// Linear in input bytes, with native-width recursion and length-checked,
/// fallibly reserved vectors. Success certifies syntax only, never truth.
pub fn decode_raw_message(bytes: &[u8]) -> Result<RawWireMessage, WireError> {
    let mut input = Reader { remaining: bytes };
    if input.take(MAGIC.len())? != MAGIC { return Err(WireError::Tag); }
    let message = RawWireMessage::get(&mut input, 0)?;
    if !input.remaining.is_empty() { return Err(WireError::Trailing); } Ok(message)
}

#[cfg(test)]
#[path = "raw_wire_tests.rs"]
mod tests;
