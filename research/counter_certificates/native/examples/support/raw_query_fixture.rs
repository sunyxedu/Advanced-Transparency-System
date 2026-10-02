//! The same public deterministic fixtures as the pinned capacity screen.
use ats_counter_certificates_research::*;
use sha2::{Digest, Sha256};

pub fn arguments() -> (&'static str, RawIndexProfile, &'static str, usize) {
    let mut args = std::env::args().skip(1);
    let (name, profile) = match args.next().as_deref() {
        Some("persistent") => ("persistent", RawIndexProfile::Persistent),
        Some("compact3k2") => ("compact3k2", RawIndexProfile::Compact { density: 3, max_keys: 2, base_height: 2 }),
        Some("compact4k2") => ("compact4k2", RawIndexProfile::Compact { density: 4, max_keys: 2, base_height: 2 }),
        Some("compact3k4") => ("compact3k4", RawIndexProfile::Compact { density: 3, max_keys: 4, base_height: 2 }),
        Some("compact16k2") => ("compact16k2", RawIndexProfile::Compact { density: 16, max_keys: 2, base_height: 2 }),
        _ => panic!("backend"),
    };
    let pattern = match args.next().as_deref() {
        Some("fresh") => "fresh", Some("hot") => "hot", Some("mixed4096") => "mixed4096", Some("fanout") => "fanout", _ => panic!("pattern"),
    };
    let count = args.next().expect("count").parse().expect("integer count"); assert!(args.next().is_none());
    (name, profile, pattern, count)
}
#[derive(Clone, Copy)]
pub struct Mapper;
impl ProjectionMapper for Mapper {
    fn id(&self) -> Hash { [41; 32] }
    fn labels(&self, raw: &[u8]) -> Result<Vec<Vec<u8>>, MappingError> {
        if raw.len() < 18 || raw[0] != 1 || raw.len() != 18 + 8 * usize::from(raw[1]) { return Err(MappingError::MalformedRecord); }
        Ok(raw[2..raw.len() - 16].chunks_exact(8).map(|bytes| bytes.to_vec()).collect())
    }
}
// These known fixture labels also supply the query oracle, independently of
// the production mapper's binary record parser and the raw adapter's encoder.
pub fn labels(position: usize, pattern: &str) -> ([u64; 8], usize) {
    let mut result = [0; 8];
    let count = match pattern {
        "fresh" => { result[0] = position as u64; 1 }, "hot" => 1,
        "mixed4096" => { result[0] = (position % 4096) as u64; 1 },
        "fanout" => match position % 8 { 0 => 0, 1 => 8, _ => { result[1] = 1 + (position % 4096) as u64; result[2] = result[1]; 3 } },
        _ => unreachable!(),
    }; (result, count)
}
pub fn raw(position: usize, pattern: &str) -> Vec<u8> {
    let (labels, count) = labels(position, pattern); let mut raw = Vec::with_capacity(18 + 8 * count);
    raw.extend([1, count as u8]); for label in &labels[..count] { raw.extend(label.to_be_bytes()); }
    raw.extend((position as u64).to_be_bytes()); raw.extend([0, 255, 0, 255, 0, 0, 1, 0]); raw
}
pub fn seed(interval: Interval) -> BucketSeed {
    let mut bytes = [0; 80];
    for part in 0..5u32 {
        let mut h = Sha256::new(); h.update(b"ats-raw-capacity/seed-fixture/v1\0");
        h.update((interval.start as u64).to_be_bytes()); h.update(interval.height.to_be_bytes()); h.update(part.to_be_bytes());
        bytes[16 * part as usize..16 * (part as usize + 1)].copy_from_slice(&h.finalize()[..16]);
    } BucketSeed::decode(bytes)
}
