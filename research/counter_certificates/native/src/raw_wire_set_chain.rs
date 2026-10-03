use super::*;

fields!(PackedSetRoot { distinct: usize, seed: Hash, hash: Hash });
fields!(PackedSetBlockProof { block: usize, data: [u64; 4], siblings: Vec<Hash> });
impl Wire for [PackedSetBlockProof; 2] {
    const MIN: usize = 2 * PackedSetBlockProof::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self[0].put(out, depth)?; self[1].put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        Ok([PackedSetBlockProof::get(input, depth)?, PackedSetBlockProof::get(input, depth)?])
    }
}
fields!(PackedSetOpening { endpoints: [PackedSetBlockProof; 2] });
fields!(SetChainLeaf { position: usize, event: Event, count: usize, chain: Hash });
fields!(SetChainStep { set: PackedSetRoot, sibling: Hash });
fields!(SetChainSourceProof { leaf: SetChainLeaf, path: Vec<SetChainStep> });
fields!(SetChainOwner { source: SetChainSourceProof, slot: PackedSetOpening });
impl Wire for SetChainExclusion {
    const MIN: usize = 1 + SetChainLeaf::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Leaf(leaf) => { 0u8.put(out, depth)?; leaf.put(out, depth) }
            Self::Branch { set, children, query, owner } => {
                1u8.put(out, depth)?; set.put(out, depth)?; children.put(out, depth)?;
                query.put(out, depth)?; owner.put(out, depth)
            }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Leaf(SetChainLeaf::get(input, depth)?)),
            1 => Ok(Self::Branch { set: PackedSetRoot::get(input, depth)?, children: <[Hash; 2]>::get(input, depth)?,
                query: PackedSetOpening::get(input, depth)?, owner: Option::get(input, depth)? }),
            _ => Err(WireError::Tag),
        }
    }
}
choices!(SetGapSibling, 33, { 0 => Earlier(Hash), 1 => Later(SetChainExclusion) });
fields!(SetGapStep { set: PackedSetRoot, sibling: SetGapSibling });
fields!(SetGapAnchor { leaf: SetChainLeaf, path: Vec<SetGapStep> });
fields!(SetGapProof { prefix: Hash, anchor: Option<SetGapAnchor>, later: Vec<SetChainExclusion> });
fields!(RawSetChainHistoryProof { gap: SetGapProof, values: Vec<Occurrence> });
fields!(SetOriginalExtensionProof { old_roots: Vec<Hash>, suffix_roots: Vec<Hash>, merge_sets: Vec<PackedSetRoot> });
fields!(SetChainSeed { interval: Interval, seed: Hash });
fields!(SetChainScheduledAppend { checkpoint: Checkpoint, disclosures: Vec<SetChainSeed> });

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_set_chain_wire_literal_disclosures_and_nested_lengths_are_canonical() {
        let first = SetChainSeed { interval: Interval { start: 0, height: 1 }, seed: [7; 32] };
        let second = SetChainSeed { interval: Interval { start: 4, height: 1 }, seed: [8; 32] };
        let third = SetChainSeed { interval: Interval { start: 0, height: 2 }, seed: [9; 32] };
        let entries = vec![SetChainScheduledAppend { checkpoint: Checkpoint { count: 1, root: [1; 32] }, disclosures: vec![] },
            SetChainScheduledAppend { checkpoint: Checkpoint { count: 3, root: [2; 32] }, disclosures: vec![first] },
            SetChainScheduledAppend { checkpoint: Checkpoint { count: 7, root: [3; 32] }, disclosures: vec![second, third] }];
        let mut literal = b"ATSRAW01".to_vec(); literal.push(5); literal.extend(3u64.to_be_bytes());
        literal.extend(1u64.to_be_bytes()); literal.extend([1; 32]); literal.extend(0u64.to_be_bytes());
        literal.extend(3u64.to_be_bytes()); literal.extend([2; 32]); literal.extend(1u64.to_be_bytes());
        literal.extend(0u64.to_be_bytes()); literal.extend(1u32.to_be_bytes()); literal.extend([7; 32]);
        literal.extend(7u64.to_be_bytes()); literal.extend([3; 32]); literal.extend(2u64.to_be_bytes());
        literal.extend(4u64.to_be_bytes()); literal.extend(1u32.to_be_bytes()); literal.extend([8; 32]);
        literal.extend(0u64.to_be_bytes()); literal.extend(2u32.to_be_bytes()); literal.extend([9; 32]);
        assert_eq!(literal.len(), 293); let message = RawWireMessage::SetChainTranscript(entries);
        assert_eq!(encode_raw_message(&message).unwrap(), literal); assert_eq!(decode_raw_message(&literal).unwrap(), message);
        for size in 0..literal.len() { assert!(decode_raw_message(&literal[..size]).is_err()); }
        for at in [9, 57, 105, 197] { let mut bad = literal.clone(); bad[at..at + 8].fill(255); assert!(decode_raw_message(&bad).is_err()); }
        let mut bad = literal.clone(); bad.push(0); assert_eq!(decode_raw_message(&bad), Err(WireError::Trailing));
        let mut bad = literal; bad[8] = 255; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag));
        assert_eq!(SetChainExclusion::MIN, 113); assert_eq!(PackedSetOpening::MIN, 96);
        assert_eq!(SetChainScheduledAppend::MIN, 48); assert_eq!(SetChainSeed::MIN, 44);
        // Generated honest gaps exercise every nested variant; fuzzing here
        // checks exact syntax preservation, not semantic authentication.
        use crate::raw_test_oracle::{context, fixture, Mapper};
        let ctx = context(RawIndexProfile::SetChain { failure_bits: 1 }); let mut p = RawLogArchive::new(ctx, Mapper).unwrap();
        for i in 0..33 { p.append_set_chain(&fixture(i).raw, |j, t| Some(crate::set_chain_oracle::seed(j, t))).unwrap(); }
        let mut accepted = 0;
        for message in [RawWireMessage::History(p.prove_history(33, b"hot").unwrap().0),
            RawWireMessage::Latest(p.prove_latest(33, b"missing").unwrap().0),
            RawWireMessage::Extension(p.prove_extension(3, 33).unwrap())] {
            let bytes = encode_raw_message(&message).unwrap();
            for size in 0..bytes.len() { assert!(decode_raw_message(&bytes[..size]).is_err()); }
            for at in 0..bytes.len() { for xor in [1, 128, 255] {
                let mut changed = bytes.clone(); changed[at] ^= xor;
                if let Ok(parsed) = decode_raw_message(&changed) { assert_eq!(encode_raw_message(&parsed).unwrap(), changed); accepted += 1; }
            } }
        }
        assert!(accepted > 0);
        println!("raw set-chain wire: accepted canonical single-byte mutations={accepted}");
    }
}
