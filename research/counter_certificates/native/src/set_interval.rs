//! A complete resumable set-chain interval kernel, not an archive scheduler.
//! Input runs and child roots must come from canonical source reconstruction.
use std::mem::size_of;
use crate::{Hash, Interval, SetChainContext, SetRun, SetRunBuilder, SetRunError, SetRunWork,
    PackedSetError, PackedSetJob, PackedSetMode, PackedSetProduct, PackedSetRoot, PackedSetTable,
    PackedSetMemory, PackedSetOpening, PackedSetWork, RepresentativeBuilder, RepresentativeError,
    RepresentativeIndex, RepresentativeMemory, RepresentativeWork, ImplicitInverseBuilder,
    ImplicitInverseIndex, InverseIndexError, InverseIndexMemory, InverseJobWork, InverseQueryWork};
use crate::packed_set::{KEY_DOMAIN, ROOT_DOMAIN};
use crate::set_chain_protocol::{BRANCH_DOMAIN, SetChainBranchDigest};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetIntervalError {
    Run(SetRunError), Set(PackedSetError), Representatives(RepresentativeError), Inverse(InverseIndexError),
    InvalidTrials, SizeOverflow, Allocation, Invariant, UnavailableSeed, TrialLimit, WrongPhase, Incomplete, Failed,
}
impl From<SetRunError> for SetIntervalError { fn from(e: SetRunError) -> Self { Self::Run(e) } }
impl From<PackedSetError> for SetIntervalError { fn from(e: PackedSetError) -> Self { Self::Set(e) } }
impl From<RepresentativeError> for SetIntervalError { fn from(e: RepresentativeError) -> Self { Self::Representatives(e) } }
impl From<InverseIndexError> for SetIntervalError { fn from(e: InverseIndexError) -> Self { Self::Inverse(e) } }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetIntervalMemory {
    pub set: PackedSetMemory, pub representatives: RepresentativeMemory, pub inverse: InverseIndexMemory,
    pub heap_bytes: usize, pub header_bytes: usize,
}
/// Immutable historical helpers. No full keys, positions or permutation array.
#[derive(Debug)]
pub struct SetIntervalTable {
    interval: Interval, set: PackedSetTable, representatives: RepresentativeIndex, inverse: ImplicitInverseIndex,
}
impl SetIntervalTable {
    pub fn interval(&self) -> Interval { self.interval }
    pub fn set(&self) -> &PackedSetTable { &self.set }
    pub fn open(&self, key: &Hash) -> PackedSetOpening { self.set.open(key) }
    fn source_position(&self, ordinal: usize) -> Option<usize> {
        let relative = self.representatives.select(ordinal)?;
        if relative >= self.interval.end()?.checked_sub(self.interval.start)? { return None; }
        self.interval.start.checked_add(relative)
    }
    pub fn memory(&self) -> SetIntervalMemory {
        let set = self.set.memory(); let representatives = self.representatives.memory(); let inverse = self.inverse.memory();
        SetIntervalMemory { heap_bytes: set.heap_bytes + representatives.heap_bytes + inverse.heap_bytes,
            header_bytes: size_of::<Self>(), set, representatives, inverse }
    }
    /// Returns an untrusted candidate. Any proof must authenticate this source
    /// key inside this same interval. The callback is normally immutable source.
    /// Rechecking the returned key prevents a changed final read from bypassing
    /// the inverse's last forward check. It does not authenticate callback data.
    pub fn locate(&self, query: &Hash, mut source_key: impl FnMut(usize) -> Option<Hash>)
        -> Option<(SetIntervalLookup, SetIntervalQueryWork)>
    {
        let mut work = SetIntervalQueryWork { key_hashes: 1, ..Default::default() };
        let slot = self.set.slot(query);
        if !slot.occupied { return Some((SetIntervalLookup::Unoccupied, work)); }
        let target = self.set.ordinal_for_slot(slot)?;
        let mut forward = |ordinal| {
            work.representative_selects += 1;
            let position = self.source_position(ordinal)?;
            work.source_reads += 1; let key = source_key(position)?;
            work.key_hashes += 1; self.set.ordinal(&key)
        };
        let (ordinal, inverse) = self.inverse.invert(target, &mut forward)?;
        work.inverse = inverse; work.representative_selects += 1;
        let position = self.source_position(ordinal)?;
        work.source_reads += 1; let key = source_key(position)?;
        work.key_hashes += 1;
        if self.set.slot(&key) != slot { return None; }
        Some((SetIntervalLookup::Owner { position, key }, work))
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetIntervalLookup { Unoccupied, Owner { position: usize, key: Hash } }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetIntervalQueryWork {
    pub key_hashes: usize, pub source_reads: usize, pub representative_selects: usize, pub inverse: InverseQueryWork,
}
#[derive(Debug)]
pub struct SetIntervalProduct {
    pub interval: Interval, pub root: Hash, pub set: PackedSetRoot,
    pub run: SetRun, pub table: Option<SetIntervalTable>,
}
impl SetIntervalProduct {
    pub fn heap_bytes(&self) -> usize { self.run.memory().heap_bytes + self.table.as_ref().map_or(0, |t| t.memory().heap_bytes) }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetIntervalStage {
    Merge, TakeRun, ReserveKeys, Keys, StartTrial, Graph, Retry, Prepared,
    Encoding, TakeSet, ReserveHelpers, EmitRepresentatives, StartRepresentatives, Representatives,
    TakeRepresentatives, StartInverse, Inverse, TakeInverse, HashSet, HashBranch, Finish, Complete, Failed,
}
impl SetIntervalStage {
    fn preparing(self) -> bool { matches!(self, Self::Merge | Self::TakeRun | Self::ReserveKeys | Self::Keys
        | Self::StartTrial | Self::Graph | Self::Retry) }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetIntervalWork {
    pub prepare_steps: usize, pub finalize_steps: usize, pub seed_requests: usize, pub trials: usize,
    pub own_allocations: usize, pub keys_copied: usize, pub representative_rows: usize,
    pub ordinal_hashes: usize, pub set_commitments: usize, pub branch_hashes: usize,
    pub merge: SetRunWork, pub packed: PackedSetWork, pub representatives: RepresentativeWork, pub inverse: InverseJobWork,
    /// Simultaneous transferred/owned vector capacities, including temporary
    /// permutation. Excludes inline headers, callbacks, allocator/free latency,
    /// external source/frontiers, publication storage and process RSS.
    pub peak_heap_bytes: usize,
}
impl SetIntervalWork {
    pub fn hashes(self) -> usize { self.packed.hashes() + self.ordinal_hashes + self.set_commitments + self.branch_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.packed.hashed_bytes() + self.ordinal_hashes as u128 * (KEY_DOMAIN.len() + 64) as u128
            + self.set_commitments as u128 * (ROOT_DOMAIN.len() + 104) as u128
            + self.branch_hashes as u128 * (BRANCH_DOMAIN.len() + 144) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.packed.sha256_compressions() + self.ordinal_hashes as u128 * (KEY_DOMAIN.len() as u128 + 64 + 9).div_ceil(64)
            + self.set_commitments as u128 * (ROOT_DOMAIN.len() as u128 + 104 + 9).div_ceil(64)
            + self.branch_hashes as u128 * (BRANCH_DOMAIN.len() as u128 + 144 + 9).div_ceil(64)
    }
}

fn reserve<T>(length: usize) -> Result<Vec<T>, SetIntervalError> {
    length.checked_mul(size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(SetIntervalError::SizeOverflow)?;
    let mut result = Vec::new(); result.try_reserve_exact(length).map_err(|_| SetIntervalError::Allocation)?; Ok(result)
}
fn accumulate_packed(a: PackedSetWork, b: PackedSetWork) -> Result<PackedSetWork, SetIntervalError> {
    macro_rules! sum { ($field:ident) => { a.$field.checked_add(b.$field).ok_or(SetIntervalError::SizeOverflow)? }; }
    Ok(PackedSetWork {
        graph_steps: sum!(graph_steps), encoding_steps: sum!(encoding_steps), allocations: sum!(allocations),
        validated_keys: sum!(validated_keys), graph_vertices: sum!(graph_vertices), key_hashes: sum!(key_hashes),
        queue_pops: sum!(queue_pops), peeled_edges: sum!(peeled_edges), oriented_keys: sum!(oriented_keys),
        zero_blocks: sum!(zero_blocks), zero_nodes: sum!(zero_nodes), rank_blocks: sum!(rank_blocks),
        leaf_hashes: sum!(leaf_hashes), parent_hashes: sum!(parent_hashes), frontier_stores: sum!(frontier_stores),
        input_capacity_bytes: a.input_capacity_bytes.max(b.input_capacity_bytes),
        peak_graph_heap_bytes: a.peak_graph_heap_bytes.max(b.peak_graph_heap_bytes), peak_heap_bytes: a.peak_heap_bytes.max(b.peak_heap_bytes),
    })
}

#[path = "set_interval_build.rs"]
mod build;
pub use build::SetIntervalJob;
