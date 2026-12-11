//! Explicit tag-5 backend and tag-7 recipe transcript. Existing backend wire
//! bytes are unchanged. Parsing is bounded syntax validation, not authentication.
use super::*;

fields!(SharedSeedBitRoot { bit_len: usize, ones: usize, hash: Hash });
fields!(SharedSeedBitProof { position: usize, prefix_ones: usize, words: [u64; 4], siblings: Vec<Hash> });
fields!(SharedSeedRoot { distinct: usize, primary: SharedSeedCoefficient, pool_count: usize,
    pool_root: Hash, capacity: SharedSeedBitRoot, selector: SharedSeedBitRoot, occupied: SharedSeedBitRoot });
choices!(SharedSeedDescriptor, 9, { 0 => Small(Vec<Hash>), 1 => Large(SharedSeedRoot) });
impl Wire for [SharedSeedBitProof; 2] {
    const MIN: usize = 2*SharedSeedBitProof::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self[0].put(out, depth)?; self[1].put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        Ok([SharedSeedBitProof::get(input, depth)?, SharedSeedBitProof::get(input, depth)?])
    }
}
fields!(SharedSeedSecondaryProof { markers: [SharedSeedBitProof; 2], coefficient: SharedSeedCoefficient, siblings: Vec<Hash> });
fields!(SharedSeedEvaluationProof { capacity: [SharedSeedBitProof; 2], secondary: Option<SharedSeedSecondaryProof>, occupied: Option<SharedSeedBitProof> });
fields!(TemporalRecord { event: Event, count: usize, chain: Hash });
fields!(TemporalSourceProof { position: usize, record: TemporalRecord, manifest: Hash, siblings: Vec<Hash> });
fields!(TemporalTableProof { birth: TemporalSourceProof, descriptor: SharedSeedDescriptor, siblings: Vec<Hash> });
fields!(TemporalLatestProof { head: Option<TemporalSourceProof>, exclusions: Vec<TemporalExclusion> });
fields!(TemporalHistoryProof { latest: TemporalLatestProof, occurrences: Vec<Occurrence> });
fields!(RawTemporalEventTranscript { recipes: Vec<SharedSeedRecipe>, checkpoint: Checkpoint });

impl Wire for SharedSeedRecipe {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Small => 0u8.put(out, depth),
            Self::Large { primary, pool, selector_bits, selector_words } => {
                1u8.put(out, depth)?; primary.put(out, depth)?; pool.put(out, depth)?;
                selector_bits.put(out, depth)?; selector_words.put(out, depth)
            }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Small),
            1 => Ok(Self::Large { primary: SharedSeedCoefficient::get(input, depth)?, pool: Vec::get(input, depth)?,
                selector_bits: usize::get(input, depth)?, selector_words: Vec::get(input, depth)? }),
            _ => Err(WireError::Tag),
        }
    }
}
impl Wire for TemporalExclusion {
    const MIN: usize = 1+TemporalSourceProof::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Leaf(p) => { 0u8.put(out, depth)?; p.put(out, depth) }
            Self::Small(p) => { 1u8.put(out, depth)?; p.put(out, depth) }
            Self::Large { table, evaluation, owner } => {
                2u8.put(out, depth)?; table.put(out, depth)?; evaluation.put(out, depth)?; owner.put(out, depth)
            }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Leaf(TemporalSourceProof::get(input, depth)?)),
            1 => Ok(Self::Small(TemporalTableProof::get(input, depth)?)),
            2 => Ok(Self::Large { table: TemporalTableProof::get(input, depth)?, evaluation: SharedSeedEvaluationProof::get(input, depth)?, owner: Option::get(input, depth)? }),
            _ => Err(WireError::Tag),
        }
    }
}
