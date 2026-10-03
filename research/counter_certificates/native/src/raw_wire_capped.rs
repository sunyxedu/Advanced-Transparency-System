use super::*;

fields!(HeadSnapshotRoot { cut: usize, distinct: usize, hash: Hash });
fields!(HeadSnapshotOpening { rank: usize, head: SetChainLeaf, siblings: Vec<Hash> });
impl Wire for HeadSnapshotProof {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Empty => 0u8.put(out, depth),
            Self::Present(p) => { 1u8.put(out, depth)?; p.put(out, depth) }
            Self::Absent { before, after } => { 2u8.put(out, depth)?; before.put(out, depth)?; after.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Empty), 1 => Ok(Self::Present(HeadSnapshotOpening::get(input, depth)?)),
            2 => Ok(Self::Absent { before: Option::get(input, depth)?, after: Option::get(input, depth)? }),
            _ => Err(WireError::Tag),
        }
    }
}
impl Wire for CappedBranch {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self { Self::Plain => 0u8.put(out, depth), Self::FullSet(s) => { 1u8.put(out, depth)?; s.put(out, depth) } }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? { 0 => Ok(Self::Plain), 1 => Ok(Self::FullSet(PackedSetRoot::get(input, depth)?)), _ => Err(WireError::Tag) }
    }
}
choices!(CappedGapSibling, 33, { 0 => Earlier(Hash), 1 => Later(SetChainExclusion) });
fields!(CappedGapStep { branch: CappedBranch, sibling: CappedGapSibling });
fields!(CappedGapAnchor { leaf: SetChainLeaf, path: Vec<CappedGapStep> });
fields!(CappedGapProof { prefix: Hash, anchor: Option<CappedGapAnchor>, later: Vec<SetChainExclusion> });
fields!(CappedEndpoint { chronology: Checkpoint, snapshot: HeadSnapshotRoot, distinct: usize, stage_start: usize, stage_distinct: usize });
impl Wire for CappedClaim {
    const MIN: usize = 1 + CappedGapProof::MIN;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Recent(p) => { 0u8.put(out, depth)?; p.put(out, depth) }
            Self::Snapshot { range, head } => { 1u8.put(out, depth)?; range.put(out, depth)?; head.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Recent(CappedGapProof::get(input, depth)?)),
            1 => Ok(Self::Snapshot { range: CappedGapProof::get(input, depth)?, head: HeadSnapshotProof::get(input, depth)? }),
            _ => Err(WireError::Tag),
        }
    }
}
fields!(CappedQueryProof { endpoint: CappedEndpoint, claim: CappedClaim });
fields!(RawCappedHistoryProof { query: CappedQueryProof, values: Vec<Occurrence> });
fields!(CappedOriginalExtensionProof { old_roots: Vec<Hash>, suffix_roots: Vec<Hash>, merge_branches: Vec<CappedBranch> });
fields!(CappedExtensionProof { old: CappedEndpoint, new: CappedEndpoint, chronology: CappedOriginalExtensionProof });
fields!(CappedScheduledAppend { checkpoint: Checkpoint, disclosures: Vec<SetChainSeed> });

#[cfg(test)]
mod tests {
    use super::*;
    fn typed<T: Wire + std::fmt::Debug + PartialEq>(v: T) {
        let mut b = Vec::new(); v.put(&mut b, 0).unwrap(); assert!(b.len() >= T::MIN);
        let mut r = Reader { remaining: &b }; assert_eq!(T::get(&mut r, 0).unwrap(), v); assert!(r.remaining.is_empty());
        for n in 0..b.len() { assert!(T::get(&mut Reader { remaining: &b[..n] }, 0).is_err()); }
    }
    #[test]
    fn raw_capped_wire_literal_types_bounds_and_canonical_nested_mutations() {
        let entry = CappedScheduledAppend { checkpoint: Checkpoint { count: 3, root: [2; 32] },
            disclosures: vec![SetChainSeed { interval: Interval { start: 0, height: 1 }, seed: [7; 32] }] };
        let mut literal = b"ATSRAW01".to_vec(); literal.push(6); literal.extend(1u64.to_be_bytes());
        literal.extend(3u64.to_be_bytes()); literal.extend([2; 32]); literal.extend(1u64.to_be_bytes());
        literal.extend(0u64.to_be_bytes()); literal.extend(1u32.to_be_bytes()); literal.extend([7; 32]);
        assert_eq!(literal.len(), 109); let message = RawWireMessage::CappedTranscript(vec![entry]);
        assert_eq!(encode_raw_message(&message).unwrap(), literal); assert_eq!(decode_raw_message(&literal).unwrap(), message);
        for at in [9, 57] { let mut bad = literal.clone(); bad[at..at + 8].fill(255); assert!(decode_raw_message(&bad).is_err()); }
        for size in 0..literal.len() { assert!(decode_raw_message(&literal[..size]).is_err()); }
        let mut bad = literal.clone(); bad.push(0); assert_eq!(decode_raw_message(&bad), Err(WireError::Trailing));
        let mut bad = literal; bad[8] = 255; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag));
        let profile = RawIndexProfile::CappedChain { failure_bits: 65535 }; let mut bytes = Vec::new(); profile.put(&mut bytes, 0).unwrap();
        assert_eq!(bytes, [4, 255, 255]); typed(profile);
        assert_eq!((CappedScheduledAppend::MIN, CappedGapStep::MIN, CappedEndpoint::MIN, CappedQueryProof::MIN), (48, 34, 112, 154));
        let opening = HeadSnapshotOpening { rank: 0, head: SetChainLeaf { position: 0, event: Event { key: [1; 32], record: [2; 32] }, count: 1, chain: [3; 32] }, siblings: vec![[4; 32]] };
        typed(HeadSnapshotProof::Empty); typed(HeadSnapshotProof::Present(opening.clone()));
        for before in [None, Some(opening.clone())] { for after in [None, Some(opening.clone())] { typed(HeadSnapshotProof::Absent { before: before.clone(), after }); } }
        typed(CappedBranch::Plain); typed(CappedBranch::FullSet(PackedSetRoot { distinct: 2, seed: [5; 32], hash: [6; 32] }));
        assert_eq!(HeadSnapshotProof::get(&mut Reader { remaining: &[3] }, 0), Err(WireError::Tag));
        assert_eq!(CappedBranch::get(&mut Reader { remaining: &[2] }, 0), Err(WireError::Tag));
        assert_eq!(CappedClaim::get(&mut Reader { remaining: &[2] }, 0), Err(WireError::Tag));
        use crate::raw_test_oracle::{context, fixture, Mapper};
        let ctx = context(RawIndexProfile::CappedChain { failure_bits: 1 }); let mut p = RawLogArchive::new(ctx, Mapper).unwrap();
        for i in 0..33 { p.append_capped(&fixture(i).raw, |j, t| Some(crate::set_chain_oracle::seed(j, t))).unwrap(); }
        let mut accepted = 0;
        for message in [RawWireMessage::History(p.prove_history(33, b"hot").unwrap().0),
            RawWireMessage::Latest(p.prove_latest(33, b"missing").unwrap().0),
            RawWireMessage::Latest(p.prove_latest(20, b"z\x07").unwrap().0),
            RawWireMessage::Extension(p.prove_extension(3, 33).unwrap())] {
            let bytes = encode_raw_message(&message).unwrap();
            for size in 0..bytes.len() { assert!(decode_raw_message(&bytes[..size]).is_err()); }
            for at in 0..bytes.len() { for xor in [1, 128, 255] {
                let mut changed = bytes.clone(); changed[at] ^= xor;
                if let Ok(parsed) = decode_raw_message(&changed) { assert_eq!(encode_raw_message(&parsed).unwrap(), changed); accepted += 1; }
            } }
        }
        assert!(accepted > 0); eprintln!("raw capped wire: accepted canonical single-byte mutations={accepted}");
    }
}
