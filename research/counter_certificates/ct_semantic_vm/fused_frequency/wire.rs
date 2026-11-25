pub use crate::class_sha::{hash, Hash};
pub use crate::raw_input::Input;

pub fn h(tag: &[u8], parts: &[&[u8]]) -> Hash {
    let mut buffer = Vec::with_capacity(tag.len() + parts.iter().map(|p| p.len()).sum::<usize>());
    buffer.extend_from_slice(tag);
    for p in parts {
        buffer.extend_from_slice(p);
    }
    hash(&buffer)
}
