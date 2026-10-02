use super::*;

impl Wire for bool {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { u8::from(*self).put(out, depth) }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? { 0 => Ok(false), 1 => Ok(true), _ => Err(WireError::Tag) }
    }
}
macro_rules! pair {
    ($type:ty) => { impl Wire for [$type; 2] {
        const MIN: usize = 2 * <$type as Wire>::MIN;
        fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> { self[0].put(out, depth)?; self[1].put(out, depth) }
        fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> { Ok([<$type>::get(input, depth)?, <$type>::get(input, depth)?]) }
    } };
}
pair!(bool); pair!(WideCounterProof);
fields!(PerfectSlotRoot { distinct: usize, seed: Hash, orientation: WideCounterRoot, counters: WideCounterRoot });
fields!(PerfectSlotOpening { bits: [bool; 2], orientation: [WideCounterProof; 2], count: usize, counter: WideCounterProof });
fields!(PerfectHeader { slots: PerfectSlotRoot, births: usize, batch: Hash });
fields!(PerfectLargeOpening { header: PerfectHeader, children: [Hash; 2] });
fields!(PerfectTailProof { record: Hash, path: Vec<SharedStep> });
fields!(PerfectClaim { group: Group, last_record: Hash, certificate: PerfectGroupCertificate });
fields!(PerfectOccupant { position: usize, event: Event, path: Vec<SharedStep>, slot: PerfectSlotOpening });
fields!(PerfectHistoryProof { roots: Vec<PerfectQueryProof> });
fields!(PerfectSummaryProof { roots: Vec<PerfectQueryProof> });
fields!(Interval { start: usize, height: u32 });
fields!(PerfectSeedRelease { interval: Interval, seed: Option<Hash> });
fields!(RawPerfectEventTranscript { disclosure: Option<PerfectSeedRelease>, checkpoint: Checkpoint });

impl Wire for PerfectBirth {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Leaf => 0u8.put(out, depth),
            Self::Dense { children, last_path } => { 1u8.put(out, depth)?; children.put(out, depth)?; last_path.put(out, depth) }
            Self::Small(opening) => { 2u8.put(out, depth)?; opening.put(out, depth) }
            Self::Large { opening, batch } => { 3u8.put(out, depth)?; opening.put(out, depth)?; batch.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Leaf), 1 => Ok(Self::Dense { children: <[Hash; 2]>::get(input, depth)?, last_path: Vec::get(input, depth)? }),
            2 => Ok(Self::Small(SmallCatalogOpening::get(input, depth)?)),
            3 => Ok(Self::Large { opening: PerfectLargeOpening::get(input, depth)?, batch: BatchProof::get(input, depth)? }), _ => Err(WireError::Tag),
        }
    }
}
impl Wire for PerfectGroupCertificate {
    const MIN: usize = 10;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Local(batch) => { 0u8.put(out, depth)?; batch.put(out, depth) }
            Self::Remote { birth, path } => { 1u8.put(out, depth)?; birth.put(out, depth)?; path.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Local(BatchProof::get(input, depth)?)),
            1 => Ok(Self::Remote { birth: PerfectBirth::get(input, depth)?, path: Vec::get(input, depth)? }), _ => Err(WireError::Tag),
        }
    }
}
impl Wire for PerfectQueryProof {
    const MIN: usize = 65;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Leaf(event) => { 0u8.put(out, depth)?; event.put(out, depth) }
            Self::Pair(events) => { 1u8.put(out, depth)?; events.put(out, depth) }
            Self::Dense { key, children, occurrences, latest } => { 2u8.put(out, depth)?; key.put(out, depth)?; children.put(out, depth)?; occurrences.put(out, depth)?; latest.put(out, depth) }
            Self::Small { opening, occurrences } => { 3u8.put(out, depth)?; opening.put(out, depth)?; occurrences.put(out, depth) }
            Self::Zero { opening, slot } => { 4u8.put(out, depth)?; opening.put(out, depth)?; slot.put(out, depth) }
            Self::Collision { opening, slot, occupant } => { 5u8.put(out, depth)?; opening.put(out, depth)?; slot.put(out, depth)?; occupant.put(out, depth) }
            Self::Group { opening, slot, claim, occurrences } => { 6u8.put(out, depth)?; opening.put(out, depth)?; slot.put(out, depth)?; claim.put(out, depth)?; occurrences.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        Ok(match u8::get(input, depth)? {
            0 => Self::Leaf(Event::get(input, depth)?), 1 => Self::Pair(<[Event; 2]>::get(input, depth)?),
            2 => Self::Dense { key: Hash::get(input, depth)?, children: <[Hash; 2]>::get(input, depth)?, occurrences: Option::get(input, depth)?, latest: Option::get(input, depth)? },
            3 => Self::Small { opening: SmallCatalogOpening::get(input, depth)?, occurrences: Option::get(input, depth)? },
            4 => Self::Zero { opening: PerfectLargeOpening::get(input, depth)?, slot: PerfectSlotOpening::get(input, depth)? },
            5 => Self::Collision { opening: PerfectLargeOpening::get(input, depth)?, slot: PerfectSlotOpening::get(input, depth)?, occupant: PerfectOccupant::get(input, depth)? },
            6 => Self::Group { opening: PerfectLargeOpening::get(input, depth)?, slot: PerfectSlotOpening::get(input, depth)?, claim: PerfectClaim::get(input, depth)?, occurrences: Option::get(input, depth)? },
            _ => return Err(WireError::Tag),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_perfect_wire_disclosures_match_literal_bytes_and_canonical_flags() {
        let entries = vec![
            RawPerfectEventTranscript { disclosure: None, checkpoint: Checkpoint { count: 1, root: [1; 32] } },
            RawPerfectEventTranscript { disclosure: Some(PerfectSeedRelease { interval: Interval { start: 0, height: 2 }, seed: None }), checkpoint: Checkpoint { count: 7, root: [2; 32] } },
            RawPerfectEventTranscript { disclosure: Some(PerfectSeedRelease { interval: Interval { start: 0, height: 3 }, seed: Some([7; 32]) }), checkpoint: Checkpoint { count: 14, root: [3; 32] } },
        ];
        let mut literal = b"ATSRAW01".to_vec(); literal.push(4); literal.extend(3u64.to_be_bytes());
        literal.push(0); literal.extend(1u64.to_be_bytes()); literal.extend([1; 32]);
        literal.push(1); literal.extend(0u64.to_be_bytes()); literal.extend(2u32.to_be_bytes()); literal.push(0);
        literal.extend(7u64.to_be_bytes()); literal.extend([2; 32]);
        literal.push(1); literal.extend(0u64.to_be_bytes()); literal.extend(3u32.to_be_bytes()); literal.push(1); literal.extend([7; 32]);
        literal.extend(14u64.to_be_bytes()); literal.extend([3; 32]);
        let message = RawWireMessage::PerfectTranscript(entries); assert_eq!(literal.len(), 198);
        assert_eq!(encode_raw_message(&message).unwrap(), literal); assert_eq!(decode_raw_message(&literal).unwrap(), message);
        for length in 0..literal.len() { assert!(decode_raw_message(&literal[..length]).is_err()); }
        for at in [17, 58, 71, 112, 125] { let mut bad = literal.clone(); bad[at] = 2; assert_eq!(decode_raw_message(&bad), Err(WireError::Tag)); }
        let mut bad = literal.clone(); bad[9..17].fill(255); assert!(decode_raw_message(&bad).is_err());
        let mut bad = literal.clone(); bad.push(0); assert_eq!(decode_raw_message(&bad), Err(WireError::Trailing));
        for value in 0..=255u8 {
            let mut reader = Reader { remaining: &[value] }; let decoded = bool::get(&mut reader, 0);
            if value < 2 { assert_eq!(decoded, Ok(value == 1)); } else { assert_eq!(decoded, Err(WireError::Tag)); }
        }
    }
}
