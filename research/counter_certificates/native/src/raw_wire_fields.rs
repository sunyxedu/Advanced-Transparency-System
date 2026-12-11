use super::*;

fields!(Event { key: Hash, record: Hash });
fields!(Occurrence { position: usize, record: Hash });
fields!(Group { count: usize, first: usize, last: usize, hash: Hash });
fields!(RankDigest { ones: usize, hash: Hash });
fields!(WideCounterRoot { block_bits: u32, bit_len: usize, node: RankDigest });
fields!(WideSelectProof { block_index: usize, words: [u64; 4], siblings: Vec<RankDigest> });
fields!(WideCounterProof { start: WideSelectProof, end: WideSelectProof });
fields!(CompactHeader { distinct: usize, seed: BucketSeed, counters: WideCounterRoot, births: usize, batch: Hash });
fields!(CompactLargeOpening { header: CompactHeader, children: [Hash; 2] });
fields!(SmallCatalogEntry { key: Hash, group: Group, last_record: Hash });
fields!(SmallCatalogOpening { entries: Vec<SmallCatalogEntry>, children: [Hash; 2] });
choices!(SharedLabel, 33, { 0 => SingleKey(Hash), 1 => Indexed(Hash) });
fields!(SharedStep { label: SharedLabel, sibling: Hash });
fields!(BatchProof { index: usize, siblings: Vec<Hash> });
fields!(CompactTailProof { record: Hash, path: Vec<SharedStep> });
fields!(CompactClaim { group: Group, last_record: Hash, certificate: CompactGroupCertificate });
fields!(CompactHistoryProof { roots: Vec<CompactQueryProof> });
fields!(CompactSummaryProof { roots: Vec<CompactQueryProof> });
fields!(SharedExtensionProof { old_roots: Vec<Hash>, suffix_roots: Vec<Hash>, merge_labels: Vec<SharedLabel> });
fields!(HistoryValue { count: usize, head: Hash, last: Occurrence });
fields!(MapStep { bit: u16, sibling: Hash });
fields!(MapProof { terminal: Option<(Hash, HistoryValue)>, path: Vec<MapStep> });
fields!(MapHistoryProof { map: MapProof, occurrences: Vec<Occurrence> });
fields!(BaselineHistoryProof { history: MapHistoryProof, chronology: Hash });
fields!(BaselineLatestProof { map: MapProof, chronology: Hash });
fields!(BaselineExtensionProof { old_map: Hash, new_map: Hash, old_roots: Vec<Hash>, suffix_roots: Vec<Hash> });
choices!(RawIndexHistoryProof, 9, { 0 => Compact(CompactHistoryProof), 1 => Persistent(BaselineHistoryProof), 2 => Perfect(PerfectHistoryProof), 3 => SetChain(RawSetChainHistoryProof), 4 => CappedChain(RawCappedHistoryProof), 5 => Temporal(TemporalHistoryProof) });
choices!(RawIndexLatestProof, 9, { 0 => Compact(CompactSummaryProof), 1 => Persistent(BaselineLatestProof), 2 => Perfect(PerfectSummaryProof), 3 => SetChain(SetGapProof), 4 => CappedChain(CappedQueryProof), 5 => Temporal(TemporalLatestProof) });
choices!(RawIndexExtensionProof, 9, { 0 => Compact(SharedExtensionProof), 1 => Persistent(BaselineExtensionProof), 2 => Perfect(SharedExtensionProof), 3 => SetChain(SetOriginalExtensionProof), 4 => CappedChain(CappedExtensionProof), 5 => Temporal(Vec<Hash>) });
fields!(RawRecordResult { position: usize, ordinal: usize, leaf_input: Vec<u8> });
fields!(RawHistoryProof { index: RawIndexHistoryProof, records: Vec<RawRecordResult> });
fields!(RawLatestProof { index: RawIndexLatestProof, record: Option<RawRecordResult> });
fields!(RawExtensionProof { source: Vec<Hash>, index: RawIndexExtensionProof });
fields!(RawLogContext { source_id: Hash, source_format: Hash, mapper_id: Hash, profile: RawIndexProfile });
fields!(Checkpoint { count: usize, root: Hash });
fields!(RawLogCheckpoint { context: RawLogContext, source_count: usize, source_root: Hash, index: Checkpoint });
fields!(ReplayAttestation { signer: Hash, signature: Vec<u8> });
fields!(RawReplayCertificate { policy_id: Hash, checkpoint: RawLogCheckpoint, source_signature: Vec<u8>, attestations: Vec<ReplayAttestation> });
choices!(RawWireMessage, 9, { 0 => History(RawHistoryProof), 1 => Latest(RawLatestProof), 2 => Extension(RawExtensionProof), 3 => Certificate(RawReplayCertificate), 4 => PerfectTranscript(Vec<RawPerfectEventTranscript>), 5 => SetChainTranscript(Vec<SetChainScheduledAppend>), 6 => CappedTranscript(Vec<CappedScheduledAppend>), 7 => TemporalTranscript(Vec<RawTemporalEventTranscript>) });

impl Wire for RawIndexProfile {
    const MIN: usize = 1;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        match self {
            Self::Compact { density, max_keys, base_height } => { 0u8.put(out, depth)?; density.put(out, depth)?; max_keys.put(out, depth)?; base_height.put(out, depth) }
            Self::Persistent => 1u8.put(out, depth),
            Self::Temporal { arity_log, failure_bits } => { 5u8.put(out, depth)?; arity_log.put(out, depth)?; failure_bits.put(out, depth) }
            Self::Perfect { max_keys, failure_bits } => { 2u8.put(out, depth)?; max_keys.put(out, depth)?; failure_bits.put(out, depth) }
            Self::SetChain { failure_bits } => { 3u8.put(out, depth)?; failure_bits.put(out, depth) }
            Self::CappedChain { failure_bits } => { 4u8.put(out, depth)?; failure_bits.put(out, depth) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        match u8::get(input, depth)? {
            0 => Ok(Self::Compact { density: u8::get(input, depth)?, max_keys: u8::get(input, depth)?, base_height: u32::get(input, depth)? }),
            1 => Ok(Self::Persistent),
            5 => Ok(Self::Temporal { arity_log: u8::get(input, depth)?, failure_bits: u16::get(input, depth)? }),
            2 => Ok(Self::Perfect { max_keys: u8::get(input, depth)?, failure_bits: u16::get(input, depth)? }),
            3 => Ok(Self::SetChain { failure_bits: u16::get(input, depth)? }),
            4 => Ok(Self::CappedChain { failure_bits: u16::get(input, depth)? }), _ => Err(WireError::Tag),
        }
    }
}
impl Wire for CompactBirth {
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
            3 => Ok(Self::Large { opening: CompactLargeOpening::get(input, depth)?, batch: BatchProof::get(input, depth)? }), _ => Err(WireError::Tag),
        }
    }
}
impl Wire for CompactGroupCertificate {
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
            1 => Ok(Self::Remote { birth: CompactBirth::get(input, depth)?, path: Vec::get(input, depth)? }), _ => Err(WireError::Tag),
        }
    }
}
impl Wire for CompactQueryProof {
    // Leaf is the shortest node. Every other variant carries at least 65 bytes.
    const MIN: usize = 65;
    fn put(&self, out: &mut Vec<u8>, depth: u32) -> Result<(), WireError> {
        if depth > usize::BITS { return Err(WireError::Depth); }
        match self {
            Self::Leaf(event) => { 0u8.put(out, depth)?; event.put(out, depth) }
            Self::Pair(events) => { 1u8.put(out, depth)?; events.put(out, depth) }
            Self::Dense { key, children, occurrences, latest } => { 2u8.put(out, depth)?; key.put(out, depth)?; children.put(out, depth)?; occurrences.put(out, depth)?; latest.put(out, depth) }
            Self::Small { opening, occurrences } => { 3u8.put(out, depth)?; opening.put(out, depth)?; occurrences.put(out, depth) }
            Self::Zero { opening, counter } => { 4u8.put(out, depth)?; opening.put(out, depth)?; counter.put(out, depth) }
            Self::Group { opening, counter, claim, occurrences } => { 5u8.put(out, depth)?; opening.put(out, depth)?; counter.put(out, depth)?; claim.put(out, depth)?; occurrences.put(out, depth) }
            Self::Split { header, left, right } => { 6u8.put(out, depth)?; header.put(out, depth)?; left.put(out, depth + 1)?; right.put(out, depth + 1) }
        }
    }
    fn get(input: &mut Reader<'_>, depth: u32) -> Result<Self, WireError> {
        if depth > usize::BITS { return Err(WireError::Depth); }
        Ok(match u8::get(input, depth)? {
            0 => Self::Leaf(Event::get(input, depth)?), 1 => Self::Pair(<[Event; 2]>::get(input, depth)?),
            2 => Self::Dense { key: Hash::get(input, depth)?, children: <[Hash; 2]>::get(input, depth)?, occurrences: Option::get(input, depth)?, latest: Option::get(input, depth)? },
            3 => Self::Small { opening: SmallCatalogOpening::get(input, depth)?, occurrences: Option::get(input, depth)? },
            4 => Self::Zero { opening: CompactLargeOpening::get(input, depth)?, counter: WideCounterProof::get(input, depth)? },
            5 => Self::Group { opening: CompactLargeOpening::get(input, depth)?, counter: WideCounterProof::get(input, depth)?, claim: CompactClaim::get(input, depth)?, occurrences: Option::get(input, depth)? },
            6 => Self::Split { header: Hash::get(input, depth)?, left: Box::new(Self::get(input, depth + 1)?), right: Box::new(Self::get(input, depth + 1)?) },
            _ => return Err(WireError::Tag),
        })
    }
}
