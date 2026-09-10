//! Experimental completed-child forest with arbitrary historical proofs.
//!
//! Only carry levels change on append. Prefix divisibility authenticates the old
//! frontier against one boundary path in the new forest. This is a research
//! candidate, not a SOTA result, production protocol, or unconditional guarantee.
use super::{
    general_log::{GeneralParameters, InclusionStep, child_scalar, record_scalar},
    prefix::{Boundary, DeferredNode, EquationBatch, FrozenNode, PrefixProof, PrefixVerifier},
    *,
};

pub mod accumulator;
pub use accumulator::{AppendWork, ForestAccumulator, ForestAppendKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub size: u64,
    pub root: Hash,
    pub context: Hash,
}

#[derive(Clone, Debug)]
pub struct FrontierOpening {
    pub commitment: Commitment,
    /// The single forward-fold prefix above the selected frontier level.
    pub higher: Option<Hash>,
    /// Encoded frontier-node hashes below it, in descending level order.
    pub lower: Vec<Hash>,
}

#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub frontier: FrontierOpening,
    pub steps: Vec<InclusionStep>,
}

impl InclusionProof {
    pub fn logical_bytes(&self) -> usize {
        48 + 32 * (usize::from(self.frontier.higher.is_some()) + self.frontier.lower.len())
            + self
                .steps
                .iter()
                .map(|step| 48 + 48 * usize::from(step.child.is_some()))
                .sum::<usize>()
    }
}

#[derive(Clone, Debug)]
pub struct BoundaryOpening {
    pub child: Commitment,
    pub opening: OpeningProof,
}

#[derive(Clone, Debug)]
pub struct ConsistencyStep {
    pub prefix: PrefixProof,
    pub boundary: Option<BoundaryOpening>,
}

#[derive(Clone, Debug, Default)]
pub struct ConsistencyProof {
    /// Common hash prefix strictly above the highest differing radix digit.
    pub higher: Option<Hash>,
    /// Nonzero frontier nodes at/below that digit, descending by level.
    pub old_frontier: Vec<Commitment>,
    pub new_frontier: Vec<Commitment>,
    pub steps: Vec<ConsistencyStep>,
}

impl ConsistencyProof {
    pub fn logical_bytes(&self) -> usize {
        32 * usize::from(self.higher.is_some())
            + 48 * (self.old_frontier.len() + self.new_frontier.len())
            + self
                .steps
                .iter()
                .map(|step| {
                    step.prefix.logical_bytes() + 1 + 96 * usize::from(step.boundary.is_some())
                })
                .sum::<usize>()
    }

    fn is_empty(&self) -> bool {
        self.higher.is_none()
            && self.old_frontier.is_empty()
            && self.new_frontier.is_empty()
            && self.steps.is_empty()
    }
}

fn child_capacity(capacities: &[u64], level: usize) -> u64 {
    if level == 0 { 1 } else { capacities[level - 1] }
}

fn occupied(size: u64, capacities: &[u64], level: usize) -> u64 {
    if level + 1 == capacities.len() {
        size
    } else {
        size % capacities[level]
    }
}

fn digit(size: u64, capacities: &[u64], level: usize) -> usize {
    (occupied(size, capacities, level) / child_capacity(capacities, level)) as usize
}

fn boundary(completed: usize) -> Boundary {
    Boundary {
        completed,
        active: None,
    }
}

fn frontier_hash(context: &Hash, level: usize, count: usize, node: &Commitment) -> Hash {
    let mut bytes = Vec::with_capacity(48);
    node.serialize_compressed(&mut bytes)
        .expect("Vec serialization");
    hash::tagged(
        b"forest/node/v1",
        &[
            context,
            &(level as u64).to_be_bytes(),
            &(count as u64).to_be_bytes(),
            &bytes,
        ],
    )
}

fn empty_frontier(context: &Hash) -> Hash {
    hash::tagged(b"forest/empty/v1", &[context])
}

fn join(left: &Hash, right: &Hash) -> Hash {
    hash::tagged(b"forest/fold/v1", &[left, right])
}

fn checkpoint(context: Hash, size: u64, fold: Hash) -> Checkpoint {
    Checkpoint {
        size,
        root: hash::tagged(
            b"forest/checkpoint/v1",
            &[&context, &size.to_be_bytes(), &fold],
        ),
        context,
    }
}

fn selected_level(size: u64, index: u64, capacities: &[u64]) -> Result<usize> {
    ensure(index < size, "forest index out of range")?;
    (0..capacities.len())
        .rev()
        .find(|&level| {
            let used = occupied(size, capacities, level);
            let base = size - used;
            index >= base
                && index
                    < base
                        + digit(size, capacities, level) as u64 * child_capacity(capacities, level)
        })
        .ok_or(Error("missing forest interval"))
}

fn differing_level(old: u64, new: u64, capacities: &[u64]) -> usize {
    (0..capacities.len())
        .rev()
        .find(|&level| digit(old, capacities, level) != digit(new, capacities, level))
        .expect("distinct bounded sizes have different digits")
}

struct Snapshot {
    nodes: Vec<Option<Commitment>>,
    prefixes: Vec<Hash>,
}

enum CachedNode<'a> {
    Eager(FrozenNode<'a>),
    Deferred(DeferredNode<'a>),
}

impl<'a> CachedNode<'a> {
    fn new(parameters: &'a super::prefix::PrefixParameters, deferred: bool) -> Self {
        if deferred {
            Self::Deferred(DeferredNode::new(parameters))
        } else {
            Self::Eager(FrozenNode::new_completed(parameters))
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Eager(n) => n.len(),
            Self::Deferred(n) => n.len(),
        }
    }

    fn retained_group_elements(&self) -> usize {
        match self {
            Self::Eager(n) => n.retained_group_elements(),
            Self::Deferred(n) => n.retained_group_elements(),
        }
    }

    fn prefix_workspace_points(&self) -> usize {
        match self {
            Self::Eager(_) => 0,
            Self::Deferred(n) => n.prefix_workspace_points(),
        }
    }

    fn ready_for_next_child(&self) -> bool {
        match self {
            Self::Eager(_) => true,
            Self::Deferred(n) => n.ready_for_next_child(),
        }
    }

    fn prefix_entries_generated(&self) -> usize {
        match self {
            Self::Eager(_) => 0,
            Self::Deferred(n) => n.prefix_entries_generated(),
        }
    }

    fn freeze(&mut self, value: Fr) -> Result<()> {
        match self {
            Self::Eager(n) => n.freeze(value),
            Self::Deferred(n) => n.freeze(value),
        }
    }

    fn commitment(&self, boundary: Boundary) -> Result<Commitment> {
        match self {
            Self::Eager(n) => n.commitment(boundary),
            Self::Deferred(n) => n.commitment(boundary),
        }
    }

    fn open(&self, boundary: Boundary, index: usize) -> Result<OpeningProof> {
        match self {
            Self::Eager(n) => n.open(boundary, index),
            Self::Deferred(n) => n.open(boundary, index),
        }
    }

    fn prove_prefix(&self, old: Boundary, new: Boundary, preserved: usize) -> Result<PrefixProof> {
        match self {
            Self::Eager(n) => n.prove_prefix(old, new, preserved),
            Self::Deferred(n) => n.prove_prefix(old, new, preserved),
        }
    }

    fn pending_columns(&self) -> usize {
        match self {
            Self::Eager(_) => 0,
            Self::Deferred(n) => n.pending_columns(),
        }
    }

    fn service(&mut self, columns: usize) -> usize {
        match self {
            Self::Eager(_) => 0,
            Self::Deferred(n) => n.service(columns),
        }
    }
}

#[derive(Clone, Copy)]
struct WitnessJob {
    level: usize,
    node: usize,
}

/// Arithmetic scheduling counters, not wall-clock or allocation guarantees.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WitnessMaintenance {
    pub pending_jobs: usize,
    pub pending_columns: usize,
    pub columns_last_append: usize,
    pub commitments_last_append: usize,
    pub columns_serviced: u128,
}

pub struct ForestLog<'a> {
    parameters: &'a GeneralParameters,
    context: Hash,
    size: u64,
    records: Vec<Vec<u8>>,
    /// Nodes are indexed by aligned interval number at each level.
    nodes: Vec<Vec<CachedNode<'a>>>,
    frontier: Vec<Option<Commitment>>,
    /// prefixes[l] folds all present nodes at levels >= l.
    prefixes: Vec<Hash>,
    freeze_events: Vec<u64>,
    current: Checkpoint,
    deferred: bool,
    service_quotas: Vec<usize>,
    witness_jobs: Vec<WitnessJob>,
    maintenance: WitnessMaintenance,
}

impl<'a> ForestLog<'a> {
    pub fn new(parameters: &'a GeneralParameters) -> Self {
        Self::with_maintenance(parameters, false)
    }

    /// Opt-in arithmetic scheduling. Published checkpoints and proof objects
    /// have the same format and values as the eager forest. Pending entries
    /// require one linear correction when queried, even if appends stop.
    /// Ordinary Rust allocation/indexing still has no worst-case time bound.
    pub fn new_deferred(parameters: &'a GeneralParameters) -> Self {
        Self::with_maintenance(parameters, true)
    }

    fn with_maintenance(parameters: &'a GeneralParameters, deferred: bool) -> Self {
        let context = hash::tagged(b"completed-child-forest/v1", &[&parameters.context]);
        let empty = empty_frontier(&context);
        let height = parameters.height();
        Self {
            parameters,
            context,
            size: 0,
            records: Vec::new(),
            nodes: (0..height).map(|_| Vec::new()).collect(),
            frontier: vec![None; height],
            prefixes: vec![empty; height + 1],
            freeze_events: vec![0; height],
            current: checkpoint(context, 0, empty),
            deferred,
            service_quotas: parameters
                .levels
                .iter()
                .enumerate()
                .map(|(level, p)| {
                    (p.capacity() as u64).div_ceil(child_capacity(&parameters.capacities, level))
                        as usize
                })
                .collect(),
            witness_jobs: Vec::new(),
            maintenance: WitnessMaintenance::default(),
        }
    }

    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    pub fn checkpoint(&self) -> Checkpoint {
        self.current
    }

    pub fn retained_group_elements(&self) -> usize {
        self.nodes
            .iter()
            .flatten()
            .map(CachedNode::retained_group_elements)
            .sum::<usize>()
            + self.frontier.iter().filter(|p| p.is_some()).count()
    }

    pub fn allocated_nodes(&self) -> usize {
        self.nodes.iter().map(Vec::len).sum()
    }

    /// Live public columns used by compact deferred parameters. These points
    /// are already included in `retained_group_elements`; capacities differ.
    pub fn prefix_update_workspace_points(&self) -> usize {
        self.nodes
            .iter()
            .flatten()
            .map(CachedNode::prefix_workspace_points)
            .sum()
    }

    /// Diagnostic scan over retained nodes, outside the append/query bounds.
    pub fn prefix_update_entries_generated(&self) -> usize {
        self.nodes
            .iter()
            .flatten()
            .map(CachedNode::prefix_entries_generated)
            .sum()
    }

    /// One event inserts a completed child. Deferred mode schedules its O(B)
    /// witness work over subsequent record appends while publishing immediately.
    pub fn freeze_events(&self) -> &[u64] {
        &self.freeze_events
    }

    pub fn witness_maintenance(&self) -> WitnessMaintenance {
        self.maintenance
    }

    /// Checks only the levels the next record will carry through. Do this
    /// before any mutation so an internal deadline failure is transactional.
    fn check_witness_deadlines(&self) -> Result<()> {
        for (level, p) in self.parameters.levels.iter().enumerate() {
            let previous = self.nodes[level].last();
            ensure(
                previous.is_none_or(CachedNode::ready_for_next_child),
                "witness service deadline missed",
            )?;
            let count = previous.map_or(0, |node| {
                if node.len() == p.capacity() {
                    0
                } else {
                    node.len()
                }
            });
            if count + 1 < p.capacity() {
                break;
            }
        }
        Ok(())
    }

    fn service_witnesses(&mut self) {
        let mut cursor = 0;
        while cursor < self.witness_jobs.len() {
            let job = self.witness_jobs[cursor];
            let node = &mut self.nodes[job.level][job.node];
            let serviced = node.service(self.service_quotas[job.level]);
            self.maintenance.pending_columns -= serviced;
            self.maintenance.columns_last_append += serviced;
            self.maintenance.columns_serviced += serviced as u128;
            if node.pending_columns() == 0 {
                self.witness_jobs.swap_remove(cursor);
            } else {
                cursor += 1;
            }
        }
        self.maintenance.pending_jobs = self.witness_jobs.len();
    }

    /// Maintains the current root. Only the carry prefix of levels is visited.
    pub fn append(&mut self, record: &[u8]) -> Result<u64> {
        ensure(self.size < self.parameters.capacity(), "forest is full")?;
        if self.deferred {
            self.check_witness_deadlines()?;
        }
        self.maintenance.columns_last_append = 0;
        self.maintenance.commitments_last_append = 0;
        let index = self.size;
        let mut value = record_scalar(index, record);
        let mut level = 0;
        loop {
            let p = &self.parameters.levels[level];
            if self.nodes[level]
                .last()
                .is_none_or(|node| node.len() == p.capacity())
            {
                self.nodes[level].push(CachedNode::new(p, self.deferred));
            }
            let node = self.nodes[level].last_mut().expect("allocated node");
            node.freeze(value)?;
            self.freeze_events[level] += 1;
            self.maintenance.commitments_last_append += 1;
            let count = node.len();
            let commitment = node.commitment(boundary(count))?;
            if self.deferred {
                self.witness_jobs.push(WitnessJob {
                    level,
                    node: self.nodes[level].len() - 1,
                });
                self.maintenance.pending_columns += p.capacity();
            }
            if count < p.capacity() || level + 1 == self.parameters.height() {
                self.frontier[level] = Some(commitment);
                let encoded = frontier_hash(&self.context, level, count, &commitment);
                let folded = join(&self.prefixes[level + 1], &encoded);
                self.prefixes[..=level].fill(folded);
                break;
            }
            self.frontier[level] = None;
            value = child_scalar(level, self.parameters.capacities[level], &commitment);
            level += 1;
        }
        self.size += 1;
        self.records.push(record.to_vec());
        self.current = checkpoint(self.context, self.size, self.prefixes[0]);
        if self.deferred {
            self.service_witnesses();
        }
        Ok(index)
    }

    fn node(&self, level: usize, base: u64) -> &CachedNode<'a> {
        &self.nodes[level][(base / self.parameters.capacities[level]) as usize]
    }

    fn snapshot(&self, size: u64) -> Result<Snapshot> {
        ensure(size <= self.size, "future forest checkpoint")?;
        let capacities = &self.parameters.capacities;
        let mut nodes = vec![None; capacities.len()];
        let mut prefixes = vec![empty_frontier(&self.context); capacities.len() + 1];
        for level in (0..capacities.len()).rev() {
            prefixes[level] = prefixes[level + 1];
            let count = digit(size, capacities, level);
            if count > 0 {
                let base = size - occupied(size, capacities, level);
                let commitment = self.node(level, base).commitment(boundary(count))?;
                nodes[level] = Some(commitment);
                prefixes[level] = join(
                    &prefixes[level + 1],
                    &frontier_hash(&self.context, level, count, &commitment),
                );
            }
        }
        Ok(Snapshot { nodes, prefixes })
    }

    pub fn checkpoint_at(&self, size: u64) -> Result<Checkpoint> {
        let snapshot = self.snapshot(size)?;
        Ok(checkpoint(self.context, size, snapshot.prefixes[0]))
    }

    pub fn prove_inclusion(&self, index: u64, size: u64) -> Result<InclusionProof> {
        let snapshot = self.snapshot(size)?;
        let capacities = &self.parameters.capacities;
        let top = selected_level(size, index, capacities)?;
        let higher = snapshot.nodes[top + 1..]
            .iter()
            .any(Option::is_some)
            .then_some(snapshot.prefixes[top + 1]);
        let lower = (0..top)
            .rev()
            .filter_map(|level| {
                snapshot.nodes[level].map(|c| {
                    frontier_hash(&self.context, level, digit(size, capacities, level), &c)
                })
            })
            .collect();
        let mut base = size - occupied(size, capacities, top);
        let mut count = digit(size, capacities, top);
        let mut steps = Vec::new();
        for level in (0..=top).rev() {
            let width = child_capacity(capacities, level);
            let slot = ((index - base) / width) as usize;
            let opening = self.node(level, base).open(boundary(count), slot)?;
            let child = if level == 0 {
                None
            } else {
                base += slot as u64 * width;
                count = self.parameters.levels[level - 1].capacity();
                Some(self.node(level - 1, base).commitment(boundary(count))?)
            };
            steps.push(InclusionStep { child, opening });
        }
        Ok(InclusionProof {
            frontier: FrontierOpening {
                commitment: snapshot.nodes[top].expect("selected frontier exists"),
                higher,
                lower,
            },
            steps,
        })
    }

    pub fn prove_consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        ensure(old <= new && new <= self.size, "invalid forest interval")?;
        if old == 0 || old == new {
            return Ok(ConsistencyProof::default());
        }
        let a = self.snapshot(old)?;
        let b = self.snapshot(new)?;
        let capacities = &self.parameters.capacities;
        let top = differing_level(old, new, capacities);
        let mut proof = ConsistencyProof {
            higher: a.nodes[top + 1..]
                .iter()
                .any(Option::is_some)
                .then_some(a.prefixes[top + 1]),
            old_frontier: a.nodes[..=top].iter().rev().flatten().copied().collect(),
            new_frontier: b.nodes[..=top].iter().rev().flatten().copied().collect(),
            steps: Vec::new(),
        };
        let mut base = old - occupied(old, capacities, top);
        let mut new_count = digit(new, capacities, top);
        for level in (0..=top).rev() {
            let count = digit(old, capacities, level);
            let node = self.node(level, base);
            let prefix = node.prove_prefix(boundary(count), boundary(new_count), count)?;
            let width = child_capacity(capacities, level);
            let descend = old % width != 0;
            let child = if descend {
                let opening = node.open(boundary(new_count), count)?;
                base += count as u64 * width;
                new_count = self.parameters.levels[level - 1].capacity();
                let child = self.node(level - 1, base).commitment(boundary(new_count))?;
                Some(BoundaryOpening { child, opening })
            } else {
                None
            };
            proof.steps.push(ConsistencyStep {
                prefix,
                boundary: child,
            });
            if !descend {
                break;
            }
        }
        Ok(proof)
    }
}

#[derive(Clone)]
pub struct ForestVerifier {
    levels: Vec<PrefixVerifier>,
    capacities: Vec<u64>,
    context: Hash,
}

enum Checks<'a> {
    Direct,
    Batched(&'a mut EquationBatch),
}

impl Checks<'_> {
    fn opening(
        &mut self,
        key: &PrefixVerifier,
        commitment: &Commitment,
        position: usize,
        value: Fr,
        proof: &OpeningProof,
    ) -> Result<()> {
        match self {
            Self::Direct => key.verify_opening(commitment, position, value, proof),
            Self::Batched(batch) => batch.opening(key, commitment, position, value, proof),
        }
    }

    fn prefix(
        &mut self,
        key: &PrefixVerifier,
        old: &Commitment,
        new: &Commitment,
        preserved: usize,
        proof: &PrefixProof,
    ) -> Result<()> {
        match self {
            Self::Direct => key.verify_prefix(old, new, preserved, proof),
            Self::Batched(batch) => batch.prefix(key, old, new, preserved, proof),
        }
    }
}

impl ForestVerifier {
    pub fn new(parameters: &GeneralParameters) -> Self {
        Self {
            levels: parameters.levels.iter().map(|p| p.verifier_key()).collect(),
            capacities: parameters.capacities.clone(),
            context: hash::tagged(b"completed-child-forest/v1", &[&parameters.context]),
        }
    }

    fn validate_checkpoint(&self, cp: &Checkpoint) -> Result<()> {
        ensure(cp.context == self.context, "wrong forest context")?;
        ensure(
            cp.size <= *self.capacities.last().expect("nonempty parameters"),
            "forest size exceeds capacity",
        )?;
        if cp.size == 0 {
            ensure(
                *cp == checkpoint(self.context, 0, empty_frontier(&self.context)),
                "invalid empty forest root",
            )?;
        }
        Ok(())
    }

    pub fn verify_inclusion(
        &self,
        cp: &Checkpoint,
        index: u64,
        record: &[u8],
        proof: &InclusionProof,
    ) -> Result<()> {
        self.inspect_inclusion(cp, index, record, proof, Checks::Direct)
    }

    pub fn verify_inclusion_batched(
        &self,
        cp: &Checkpoint,
        index: u64,
        record: &[u8],
        proof: &InclusionProof,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<()> {
        let mut batch = EquationBatch::new(&self.levels[0]);
        self.inspect_inclusion(cp, index, record, proof, Checks::Batched(&mut batch))?;
        batch.verify(rng)
    }

    fn inspect_inclusion(
        &self,
        cp: &Checkpoint,
        index: u64,
        record: &[u8],
        proof: &InclusionProof,
        mut checks: Checks<'_>,
    ) -> Result<()> {
        self.validate_checkpoint(cp)?;
        let top = selected_level(cp.size, index, &self.capacities)?;
        ensure(proof.steps.len() == top + 1, "wrong forest path length")?;
        let has_higher =
            (top + 1..self.capacities.len()).any(|l| digit(cp.size, &self.capacities, l) > 0);
        ensure(
            proof.frontier.higher.is_some() == has_higher,
            "wrong forest higher prefix shape",
        )?;
        let lower_count = (0..top)
            .filter(|&l| digit(cp.size, &self.capacities, l) > 0)
            .count();
        ensure(
            proof.frontier.lower.len() == lower_count,
            "wrong forest suffix length",
        )?;
        let mut folded = proof
            .frontier
            .higher
            .unwrap_or_else(|| empty_frontier(&self.context));
        folded = join(
            &folded,
            &frontier_hash(
                &self.context,
                top,
                digit(cp.size, &self.capacities, top),
                &proof.frontier.commitment,
            ),
        );
        for right in &proof.frontier.lower {
            folded = join(&folded, right);
        }
        ensure(
            checkpoint(self.context, cp.size, folded) == *cp,
            "forest root mismatch",
        )?;

        let mut current = proof.frontier.commitment;
        let mut base = cp.size - occupied(cp.size, &self.capacities, top);
        for (step, level) in proof.steps.iter().zip((0..=top).rev()) {
            let width = child_capacity(&self.capacities, level);
            let slot = ((index - base) / width) as usize;
            let value = if level == 0 {
                ensure(step.child.is_none(), "unexpected forest leaf child")?;
                record_scalar(index, record)
            } else {
                let child = step.child.as_ref().ok_or(Error("missing forest child"))?;
                child_scalar(level - 1, width, child)
            };
            checks.opening(&self.levels[level], &current, slot, value, &step.opening)?;
            if let Some(child) = step.child {
                current = child;
                base += slot as u64 * width;
            }
        }
        Ok(())
    }

    pub fn verify_consistency(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
    ) -> Result<()> {
        self.inspect_consistency(old, new, proof, Checks::Direct)
    }

    pub fn verify_consistency_batched(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<()> {
        let mut batch = EquationBatch::new(&self.levels[0]);
        self.inspect_consistency(old, new, proof, Checks::Batched(&mut batch))?;
        batch.verify(rng)
    }

    fn lower_frontier(
        &self,
        cp: &Checkpoint,
        top: usize,
        higher: Option<Hash>,
        values: &[Commitment],
    ) -> Result<Vec<Option<Commitment>>> {
        let count = (0..=top)
            .filter(|&l| digit(cp.size, &self.capacities, l) > 0)
            .count();
        ensure(values.len() == count, "wrong forest frontier length")?;
        let mut nodes = vec![None; top + 1];
        let mut folded = higher.unwrap_or_else(|| empty_frontier(&self.context));
        let mut next = values.iter();
        for level in (0..=top).rev() {
            let count = digit(cp.size, &self.capacities, level);
            if count > 0 {
                let point = *next.next().expect("checked frontier length");
                ensure(
                    point.is_on_curve() && point.is_in_correct_subgroup_assuming_on_curve(),
                    "invalid forest commitment",
                )?;
                folded = join(&folded, &frontier_hash(&self.context, level, count, &point));
                nodes[level] = Some(point);
            }
        }
        ensure(
            checkpoint(self.context, cp.size, folded) == *cp,
            "forest root mismatch",
        )?;
        Ok(nodes)
    }

    fn inspect_consistency(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
        mut checks: Checks<'_>,
    ) -> Result<()> {
        self.validate_checkpoint(old)?;
        self.validate_checkpoint(new)?;
        ensure(old.size <= new.size, "forest rollback")?;
        if old.size == 0 || old.size == new.size {
            ensure(proof.is_empty(), "noncanonical trivial forest proof")?;
            if old.size == new.size {
                ensure(old == new, "unequal forest checkpoints at one size")?;
            }
            return Ok(());
        }
        let top = differing_level(old.size, new.size, &self.capacities);
        let has_higher =
            (top + 1..self.capacities.len()).any(|l| digit(old.size, &self.capacities, l) > 0);
        ensure(
            proof.higher.is_some() == has_higher,
            "wrong common forest prefix shape",
        )?;
        let a = self.lower_frontier(old, top, proof.higher, &proof.old_frontier)?;
        let b = self.lower_frontier(new, top, proof.higher, &proof.new_frontier)?;
        let mut current = b[top].expect("highest new digit is nonzero");
        let mut cursor = 0;
        for level in (0..=top).rev() {
            let step = proof
                .steps
                .get(cursor)
                .ok_or(Error("short forest consistency path"))?;
            cursor += 1;
            let count = digit(old.size, &self.capacities, level);
            let old_node = a[level].unwrap_or_else(Commitment::zero);
            checks.prefix(
                &self.levels[level],
                &old_node,
                &current,
                count,
                &step.prefix,
            )?;
            let width = child_capacity(&self.capacities, level);
            let descend = old.size % width != 0;
            ensure(
                step.boundary.is_some() == descend,
                "wrong forest boundary shape",
            )?;
            if let Some(boundary) = &step.boundary {
                checks.opening(
                    &self.levels[level],
                    &current,
                    count,
                    child_scalar(level - 1, width, &boundary.child),
                    &boundary.opening,
                )?;
                current = boundary.child;
            } else {
                break;
            }
        }
        ensure(
            cursor == proof.steps.len(),
            "extra forest consistency steps",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};
    use setup::PublicPowers;

    fn parameters(widths: &[usize], seed: u64) -> GeneralParameters {
        let mut rng = StdRng::seed_from_u64(seed);
        let degree = *widths.iter().max().unwrap();
        let a = PublicPowers::insecure_test_setup(degree, &mut rng).unwrap();
        let b = PublicPowers::insecure_test_setup(degree, &mut rng).unwrap();
        GeneralParameters::from_shared_powers(widths, &a, &b).unwrap()
    }

    fn reference_node(
        p: &GeneralParameters,
        level: usize,
        start: usize,
        count: usize,
        records: &[Vec<u8>],
    ) -> Commitment {
        let mut sum = G1Projective::zero();
        for slot in 0..count {
            let value = if level == 0 {
                record_scalar((start + slot) as u64, &records[start + slot])
            } else {
                let width = p.capacities[level - 1];
                let child = reference_node(
                    p,
                    level - 1,
                    start + slot * width as usize,
                    p.levels[level - 1].capacity(),
                    records,
                );
                child_scalar(level - 1, width, &child)
            };
            sum += p.levels[level].basis(slot) * value;
        }
        sum.into_affine()
    }

    // This directly partitions the record prefix and recomputes each subtree
    // from a flat basis sum. It uses no FrozenNode rows, carry state, or digit().
    fn reference_root(p: &GeneralParameters, records: &[Vec<u8>]) -> Checkpoint {
        let context = hash::tagged(b"completed-child-forest/v1", &[&p.context]);
        let mut remaining = records.len();
        let mut start = 0;
        let mut folded = empty_frontier(&context);
        for level in (0..p.height()).rev() {
            let width = if level == 0 {
                1
            } else {
                p.capacities[level - 1] as usize
            };
            let count = remaining / width;
            if count > 0 {
                let node = reference_node(p, level, start, count, records);
                folded = join(&folded, &frontier_hash(&context, level, count, &node));
            }
            start += count * width;
            remaining %= width;
        }
        checkpoint(context, records.len() as u64, folded)
    }

    fn same_inclusion(a: &InclusionProof, b: &InclusionProof) {
        assert_eq!(a.frontier.commitment, b.frontier.commitment);
        assert_eq!(a.frontier.higher, b.frontier.higher);
        assert_eq!(a.frontier.lower, b.frontier.lower);
        assert_eq!(a.steps.len(), b.steps.len());
        for (a, b) in a.steps.iter().zip(&b.steps) {
            assert_eq!(a.child, b.child);
            assert_eq!(a.opening.witness, b.opening.witness);
        }
        assert_eq!(a.logical_bytes(), b.logical_bytes());
    }

    fn same_consistency(a: &ConsistencyProof, b: &ConsistencyProof) {
        assert_eq!(a.higher, b.higher);
        assert_eq!(a.old_frontier, b.old_frontier);
        assert_eq!(a.new_frontier, b.new_frontier);
        assert_eq!(a.steps.len(), b.steps.len());
        for (a, b) in a.steps.iter().zip(&b.steps) {
            match (&a.prefix, &b.prefix) {
                (PrefixProof::Empty, PrefixProof::Empty)
                | (PrefixProof::Equal, PrefixProof::Equal) => {}
                (PrefixProof::Proper(a), PrefixProof::Proper(b)) => {
                    assert_eq!(a.quotient, b.quotient);
                    assert_eq!(a.divisor, b.divisor);
                    assert_eq!(a.authentication.witness, b.authentication.witness);
                }
                _ => panic!("different prefix proof shapes"),
            }
            match (&a.boundary, &b.boundary) {
                (None, None) => {}
                (Some(a), Some(b)) => {
                    assert_eq!(a.child, b.child);
                    assert_eq!(a.opening.witness, b.opening.witness);
                }
                _ => panic!("different boundary shapes"),
            }
        }
        assert_eq!(a.logical_bytes(), b.logical_bytes());
    }

    #[test]
    fn deferred_forests_preserve_all_past_proofs_during_service_and_after_stopping() {
        compare_deferred_histories(false);
    }

    #[test]
    fn compact_forests_preserve_all_past_proofs_during_service_and_after_stopping() {
        compare_deferred_histories(true);
    }

    fn compare_deferred_histories(compact: bool) {
        let mut inclusion_comparisons = 0;
        let mut consistency_comparisons = 0;
        for (case, widths) in [&[2, 2, 4][..], &[2, 8], &[4, 2], &[2, 2, 2, 4]]
            .into_iter()
            .enumerate()
        {
            let mut rng = StdRng::seed_from_u64(2610 + case as u64);
            let degree = *widths.iter().max().unwrap();
            let a = PublicPowers::insecure_test_setup(degree, &mut rng).unwrap();
            let b = PublicPowers::insecure_test_setup(degree, &mut rng).unwrap();
            let mut p = GeneralParameters::from_shared_powers(widths, &a, &b).unwrap();
            let mut q = if compact {
                GeneralParameters::from_shared_powers_compact(widths, &a, &b).unwrap()
            } else {
                GeneralParameters::from_shared_powers(widths, &a, &b).unwrap()
            };
            if case % 2 == 1 {
                p.precompute_opening_updates();
                q.precompute_opening_updates();
            }
            assert_eq!(p.context, q.context);
            let verifier = ForestVerifier::new(&p);
            let mut eager = ForestLog::new(&p);
            let mut deferred = ForestLog::new_deferred(&q);
            assert_eq!(
                deferred.witness_maintenance(),
                WitnessMaintenance::default()
            );
            assert_eq!(deferred.allocated_nodes(), 0);
            assert_eq!(deferred.prefix_update_workspace_points(), 0);
            let quota_sum: usize = deferred.service_quotas.iter().sum();
            let mut records = Vec::new();
            let mut checkpoints = vec![deferred.checkpoint()];
            let mut detached_inclusions = Vec::new();
            let mut detached_consistencies = Vec::new();
            for index in 0..p.capacity() {
                let record = match index % 3 {
                    0 => Vec::new(),
                    1 => vec![0, 255, 0, 255],
                    _ => index.to_le_bytes().to_vec(),
                };
                eager.append(&record).unwrap();
                deferred.append(&record).unwrap();
                records.push(record);
                let now = index + 1;
                assert_eq!(deferred.checkpoint(), eager.checkpoint());
                assert_eq!(deferred.checkpoint(), reference_root(&p, &records));
                assert_eq!(deferred.freeze_events(), eager.freeze_events());
                checkpoints.push(deferred.checkpoint());
                let status = deferred.witness_maintenance();
                assert!(
                    deferred.prefix_update_entries_generated() as u128 <= status.columns_serviced
                );
                assert!(
                    deferred.prefix_update_workspace_points() <= 2 * widths.iter().sum::<usize>()
                );
                assert!(status.pending_jobs <= p.height());
                assert!(status.columns_last_append <= quota_sum);
                let released: u128 = widths
                    .iter()
                    .enumerate()
                    .map(|(l, b)| u128::from(now / child_capacity(&p.capacities, l)) * *b as u128)
                    .sum();
                assert_eq!(
                    status.columns_serviced + status.pending_columns as u128,
                    released
                );
                let mut expected_pending = 0;
                for (l, width) in widths.iter().enumerate() {
                    let period = child_capacity(&p.capacities, l);
                    if now >= period {
                        let elapsed = (now % period + 1) as usize;
                        expected_pending +=
                            width.saturating_sub(elapsed * deferred.service_quotas[l]);
                    }
                    assert!(
                        deferred.nodes[l]
                            .iter()
                            .filter(|n| n.pending_columns() > 0)
                            .count()
                            <= 1
                    );
                }
                assert_eq!(status.pending_columns, expected_pending);
                for n in 0..=now {
                    assert_eq!(
                        deferred.checkpoint_at(n).unwrap(),
                        eager.checkpoint_at(n).unwrap()
                    );
                    for i in 0..n {
                        same_inclusion(
                            &deferred.prove_inclusion(i, n).unwrap(),
                            &eager.prove_inclusion(i, n).unwrap(),
                        );
                        inclusion_comparisons += 1;
                    }
                    for m in 0..=n {
                        same_consistency(
                            &deferred.prove_consistency(m, n).unwrap(),
                            &eager.prove_consistency(m, n).unwrap(),
                        );
                        consistency_comparisons += 1;
                    }
                }
                assert_eq!(
                    deferred.witness_maintenance(),
                    status,
                    "queries must not service rows"
                );
                for i in [0, index] {
                    detached_inclusions.push((now, i, deferred.prove_inclusion(i, now).unwrap()));
                }
                for m in [index, now / 3] {
                    detached_consistencies.push((
                        m,
                        now,
                        deferred.prove_consistency(m, now).unwrap(),
                    ));
                }
            }
            // The top full node deliberately remains unfinished at capacity.
            assert!(deferred.witness_maintenance().pending_columns > 0);
            let before = (
                deferred.checkpoint(),
                deferred.witness_maintenance(),
                deferred.retained_group_elements(),
            );
            assert!(deferred.append(b"full").is_err());
            assert!(deferred.prove_inclusion(0, 0).is_err());
            assert!(deferred.prove_consistency(2, 1).is_err());
            assert!(deferred.checkpoint_at(p.capacity() + 1).is_err());
            assert_eq!(
                before,
                (
                    deferred.checkpoint(),
                    deferred.witness_maintenance(),
                    deferred.retained_group_elements()
                )
            );
            drop(eager);
            drop(deferred);
            drop(p);
            drop(q);
            let mut coins = StdRng::seed_from_u64(2620 + case as u64);
            for (n, i, proof) in detached_inclusions {
                verifier
                    .verify_inclusion(&checkpoints[n as usize], i, &records[i as usize], &proof)
                    .unwrap();
                verifier
                    .verify_inclusion_batched(
                        &checkpoints[n as usize],
                        i,
                        &records[i as usize],
                        &proof,
                        &mut coins,
                    )
                    .unwrap();
            }
            for (m, n, proof) in detached_consistencies {
                verifier
                    .verify_consistency(&checkpoints[m as usize], &checkpoints[n as usize], &proof)
                    .unwrap();
                verifier
                    .verify_consistency_batched(
                        &checkpoints[m as usize],
                        &checkpoints[n as usize],
                        &proof,
                        &mut coins,
                    )
                    .unwrap();
            }
        }
        assert_eq!(inclusion_comparisons, 7736);
        assert_eq!(consistency_comparisons, 8644);
    }

    #[test]
    fn missed_internal_service_deadline_rejects_before_carry_mutation() {
        let p = parameters(&[2, 4], 2630);
        let mut log = ForestLog::new_deferred(&p);
        log.append(b"a").unwrap();
        log.append(b"b").unwrap();
        assert!(log.witness_maintenance().pending_columns > 0);
        // Simulate a scheduler fault through private test access.
        log.witness_jobs.clear();
        log.append(b"c").unwrap();
        let before = (
            log.checkpoint(),
            log.freeze_events().to_vec(),
            log.retained_group_elements(),
            log.witness_maintenance(),
            log.records.clone(),
        );
        assert!(log.append(b"d").is_err());
        assert_eq!(
            before,
            (
                log.checkpoint(),
                log.freeze_events().to_vec(),
                log.retained_group_elements(),
                log.witness_maintenance(),
                log.records.clone()
            )
        );
    }

    #[test]
    fn all_small_histories_have_detached_inclusion_and_consistency_proofs() {
        for (case, widths) in [&[2][..], &[2, 4], &[4, 2], &[2, 2, 2, 2]]
            .into_iter()
            .enumerate()
        {
            let mut p = parameters(widths, 2101);
            let vk = ForestVerifier::new(&p);
            if case % 2 == 1 {
                p.precompute_opening_updates();
                assert_eq!(
                    p.opening_update_table_points(),
                    widths.iter().map(|b| b * b).sum::<usize>()
                );
            }
            let mut log = ForestLog::new(&p);
            assert!(log.is_empty());
            assert_eq!(log.allocated_nodes(), 0);
            assert_eq!(log.retained_group_elements(), 0);
            let mut records = Vec::new();
            let mut checkpoints = vec![log.checkpoint()];
            for i in 0..p.capacity() {
                let record = format!("repeated-record-{}", i % 3).into_bytes();
                records.push(record.clone());
                assert_eq!(log.append(&record).unwrap(), i);
                assert_eq!(log.checkpoint(), reference_root(&p, &records));
                assert_eq!(log.len(), i + 1);
                checkpoints.push(log.checkpoint());
                for level in 0..p.height() {
                    let expected = (i + 1) / child_capacity(&p.capacities, level);
                    assert_eq!(log.freeze_events()[level], expected);
                    for node in &log.nodes[level] {
                        let t = node.len();
                        let live = if t < p.levels[level].capacity() {
                            p.levels[level].capacity()
                        } else {
                            0
                        };
                        assert_eq!(node.retained_group_elements(), (t + 1) * (t + 2) + live);
                        assert!(node.open(boundary(t), t).is_err());
                        assert!(
                            node.commitment(Boundary {
                                completed: t,
                                active: Some(Fr::from(1u64))
                            })
                            .is_err()
                        );
                    }
                }
            }
            let last = log.checkpoint();
            let events = log.freeze_events().to_vec();
            let groups = log.retained_group_elements();
            assert!(log.append(b"too many").is_err());
            assert_eq!(log.checkpoint(), last);
            assert_eq!(log.freeze_events(), events);
            assert_eq!(log.retained_group_elements(), groups);
            assert!(log.checkpoint_at(p.capacity() + 1).is_err());
            assert!(log.prove_consistency(2, 1).is_err());
            assert!(log.prove_inclusion(0, 0).is_err());

            let mut inclusions = Vec::new();
            let mut consistencies = Vec::new();
            for n in 0..=p.capacity() {
                assert_eq!(log.checkpoint_at(n).unwrap(), checkpoints[n as usize]);
                for i in 0..n {
                    inclusions.push((n, i, log.prove_inclusion(i, n).unwrap()));
                }
                for m in 0..=n {
                    consistencies.push((m, n, log.prove_consistency(m, n).unwrap()));
                }
            }
            drop(log);
            drop(p);
            // Deterministic test coins only; production batching requires fresh
            // private verifier randomness independent of the fixed proof.
            let mut coins = StdRng::seed_from_u64(2102);
            for (n, i, proof) in inclusions {
                let cp = checkpoints[n as usize];
                vk.verify_inclusion(&cp, i, &records[i as usize], &proof)
                    .unwrap();
                vk.verify_inclusion_batched(&cp, i, &records[i as usize], &proof, &mut coins)
                    .unwrap();
            }
            for (m, n, proof) in consistencies {
                let old = checkpoints[m as usize];
                let new = checkpoints[n as usize];
                vk.verify_consistency(&old, &new, &proof).unwrap();
                vk.verify_consistency_batched(&old, &new, &proof, &mut coins)
                    .unwrap();
            }
        }
    }

    struct NoCoins;
    impl RngCore for NoCoins {
        fn next_u32(&mut self) -> u32 {
            panic!("coins consumed for malformed proof")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("coins consumed for malformed proof")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("coins consumed for malformed proof")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), rand::Error> {
            panic!("coins consumed for malformed proof")
        }
    }
    impl CryptoRng for NoCoins {}

    #[test]
    fn frontier_bindings_and_boundary_equations_reject_inconsistent_histories() {
        let p = parameters(&[2, 2, 2, 2], 2111);
        let vk = ForestVerifier::new(&p);
        let mut a = ForestLog::new(&p);
        let mut b = ForestLog::new(&p);
        for i in 0..16u64 {
            a.append(&i.to_be_bytes()).unwrap();
            b.append(&(if i == 0 { 100 } else { i }).to_be_bytes())
                .unwrap();
        }
        let old = a.checkpoint_at(5).unwrap();
        let new = a.checkpoint();
        let good = a.prove_consistency(5, 16).unwrap();
        let mut coins = StdRng::seed_from_u64(2112);
        let check_bad = |proof: &ConsistencyProof, coins: &mut StdRng| {
            assert!(vk.verify_consistency(&old, &new, proof).is_err());
            assert!(
                vk.verify_consistency_batched(&old, &new, proof, coins)
                    .is_err()
            );
        };
        let mut bad = good.clone();
        bad.steps.pop();
        assert!(
            vk.verify_consistency_batched(&old, &new, &bad, &mut NoCoins)
                .is_err()
        );
        let mut bad = good.clone();
        bad.old_frontier.pop();
        assert!(
            vk.verify_consistency_batched(&old, &new, &bad, &mut NoCoins)
                .is_err()
        );
        let mut bad = good.clone();
        bad.higher = Some([0; 32]);
        assert!(
            vk.verify_consistency_batched(&old, &new, &bad, &mut NoCoins)
                .is_err()
        );
        let mut bad = good.clone();
        let proper = bad
            .steps
            .iter_mut()
            .find_map(|s| match &mut s.prefix {
                PrefixProof::Proper(p) => Some(p),
                _ => None,
            })
            .unwrap();
        proper.quotient = (proper.quotient.into_group() + G1Projective::generator()).into_affine();
        check_bad(&bad, &mut coins);
        let mut bad = good.clone();
        let proper = bad
            .steps
            .iter_mut()
            .find_map(|s| match &mut s.prefix {
                PrefixProof::Proper(p) => Some(p),
                _ => None,
            })
            .unwrap();
        proper.authentication.witness =
            (proper.authentication.witness.into_group() + G1Projective::generator()).into_affine();
        check_bad(&bad, &mut coins);
        let mut bad = good.clone();
        let opening = &mut bad.steps[0].boundary.as_mut().unwrap().opening;
        opening.witness = (opening.witness.into_group() + G1Projective::generator()).into_affine();
        check_bad(&bad, &mut coins);

        // Both root encodings are honest, but their overlapping records differ.
        // Substitute A's old frontier into B's otherwise honest interval proof.
        let mut mixed = b.prove_consistency(5, 16).unwrap();
        mixed.old_frontier = good.old_frontier.clone();
        assert!(
            vk.verify_consistency(&old, &b.checkpoint(), &mixed)
                .is_err()
        );
        assert!(
            vk.verify_consistency_batched(&old, &b.checkpoint(), &mixed, &mut coins)
                .is_err()
        );

        let cp = a.checkpoint_at(13).unwrap();
        for i in [0u64, 8, 12] {
            let proof = a.prove_inclusion(i, 13).unwrap();
            assert!(vk.verify_inclusion(&cp, i, b"changed", &proof).is_err());
            assert!(
                vk.verify_inclusion_batched(&cp, i, b"changed", &proof, &mut coins)
                    .is_err()
            );
            let mut bad = proof.clone();
            bad.steps.pop();
            assert!(
                vk.verify_inclusion_batched(&cp, i, &i.to_be_bytes(), &bad, &mut NoCoins)
                    .is_err()
            );
            let mut bad = proof.clone();
            bad.frontier.lower.push([0; 32]);
            assert!(
                vk.verify_inclusion_batched(&cp, i, &i.to_be_bytes(), &bad, &mut NoCoins)
                    .is_err()
            );
            let mut bad = proof.clone();
            if let Some(higher) = &mut bad.frontier.higher {
                higher[0] ^= 1;
            } else {
                bad.frontier.commitment = (bad.frontier.commitment.into_group()
                    + G1Projective::generator())
                .into_affine();
            }
            assert!(
                vk.verify_inclusion_batched(&cp, i, &i.to_be_bytes(), &bad, &mut NoCoins)
                    .is_err()
            );
            let mut wrong_context = cp;
            wrong_context.context[0] ^= 1;
            assert!(
                vk.verify_inclusion_batched(
                    &wrong_context,
                    i,
                    &i.to_be_bytes(),
                    &proof,
                    &mut NoCoins
                )
                .is_err()
            );
        }
        assert!(
            vk.verify_consistency_batched(&new, &old, &good, &mut NoCoins)
                .is_err()
        );
        vk.verify_consistency_batched(&new, &new, &ConsistencyProof::default(), &mut NoCoins)
            .unwrap();
        let mut wrong_empty = a.checkpoint_at(0).unwrap();
        wrong_empty.root[0] ^= 1;
        assert!(
            vk.verify_consistency_batched(
                &wrong_empty,
                &new,
                &ConsistencyProof::default(),
                &mut NoCoins
            )
            .is_err()
        );
    }

    #[test]
    fn untouched_upper_levels_allocate_no_nodes_and_mixed_keys_do_not_batch() {
        let p = parameters(&[2; 20], 2121);
        let mut log = ForestLog::new(&p);
        for i in 0..33u64 {
            log.append(&i.to_be_bytes()).unwrap();
        }
        for level in 0..p.height() {
            let events = 33 / child_capacity(&p.capacities, level);
            assert_eq!(log.freeze_events()[level], events);
            assert_eq!(log.nodes[level].len() as u64, events.div_ceil(2));
        }
        assert_eq!(log.nodes[6..].iter().map(Vec::len).sum::<usize>(), 0);
        let mut rng = StdRng::seed_from_u64(2122);
        let p = GeneralParameters::insecure_test_setup_with_widths(&[2, 2, 2], &mut rng).unwrap();
        let vk = ForestVerifier::new(&p);
        let mut log = ForestLog::new(&p);
        for i in 0..8u64 {
            log.append(&i.to_be_bytes()).unwrap();
        }
        let proof = log.prove_inclusion(0, 8).unwrap();
        vk.verify_inclusion(&log.checkpoint(), 0, &0u64.to_be_bytes(), &proof)
            .unwrap();
        assert!(
            vk.verify_inclusion_batched(
                &log.checkpoint(),
                0,
                &0u64.to_be_bytes(),
                &proof,
                &mut NoCoins
            )
            .is_err()
        );
    }
    #[test]
    fn root_accumulator_matches_archived_forests_and_flat_reconstruction() {
        let schedules: &[&[usize]] =
            &[&[2], &[2, 2], &[2, 4], &[4, 2, 2], &[2, 2, 4, 16], &[16, 2]];
        for (case, widths) in schedules.iter().enumerate() {
            let p = parameters(widths, 7100 + case as u64);
            let key = ForestAppendKey::from_parameters(&p);
            assert_eq!(key.retained_group_elements(), widths.iter().sum());
            assert_eq!(key.capacity(), p.capacity());
            assert_eq!(key.height(), p.height());
            let mut root = ForestAccumulator::new(&key);
            let mut eager = ForestLog::new(&p);
            let mut deferred = ForestLog::new_deferred(&p);
            assert_eq!(root.checkpoint(), reference_root(&p, &[]));
            assert!(root.is_empty());
            let mut records = Vec::new();
            for index in 0..p.capacity() {
                let record = match index % 5 {
                    0 => Vec::new(),
                    1 => vec![0],
                    2 => b"repeated record".to_vec(),
                    3 => index.to_be_bytes().to_vec(),
                    _ => vec![0xff; index as usize % 17 + 1],
                };
                let before_work = root.work().commitment_updates;
                assert_eq!(root.append(&record).unwrap(), index);
                eager.append(&record).unwrap();
                deferred.append(&record).unwrap();
                records.push(record);
                assert_eq!(root.checkpoint(), eager.checkpoint());
                assert_eq!(root.checkpoint(), deferred.checkpoint());
                let n = index + 1;
                assert_eq!(root.len(), n);
                assert!(!root.is_empty());
                assert_eq!(root.retained_group_elements(), widths.len());
                let mut span = 1;
                let mut expected = 0;
                for width in *widths {
                    expected += u128::from(n / span);
                    span *= *width as u64;
                }
                assert_eq!(root.work().commitment_updates, expected);
                assert_eq!(
                    root.work().last_commitment_updates as u128,
                    expected - before_work
                );
                assert!(expected < 2 * u128::from(n));
                assert!(root.work().last_commitment_updates <= widths.len());
                if n <= 8 || [p.capacity() / 2, p.capacity() - 1, p.capacity()].contains(&n) {
                    assert_eq!(root.checkpoint(), reference_root(&p, &records));
                }
            }
            let before = root.clone();
            assert!(root.append(b"past capacity").is_err());
            assert_eq!(root, before);
        }
    }

    #[test]
    fn root_accumulator_keys_survive_setup_and_archive_deletion() {
        let p = parameters(&[2, 4, 4], 7109);
        let key = ForestAppendKey::from_parameters(&p);
        let records: Vec<_> = (0..p.capacity())
            .map(|i| i.to_be_bytes().to_vec())
            .collect();
        let mut archived = ForestLog::new_deferred(&p);
        let mut checkpoints = vec![archived.checkpoint()];
        for record in &records {
            archived.append(record).unwrap();
            checkpoints.push(archived.checkpoint());
        }
        drop(archived);
        drop(p);
        let mut root = ForestAccumulator::new(&key);
        drop(key);
        assert_eq!(root.checkpoint(), checkpoints[0]);
        for (i, record) in records.iter().enumerate() {
            root.append(record).unwrap();
            assert_eq!(root.checkpoint(), checkpoints[i + 1]);
        }
    }

    #[test]
    fn root_accumulator_clones_are_independent_and_contexts_stay_bound() {
        let p = parameters(&[2, 2, 4], 7110);
        let key = ForestAppendKey::from_parameters(&p);
        let mut root = ForestAccumulator::new(&key);
        let mut records = vec![Vec::new(), b"same".to_vec(), vec![0, 255]];
        for record in &records {
            root.append(record).unwrap();
        }
        let before = root.clone();
        let mut fork = root.clone();
        fork.append(b"fork").unwrap();
        assert_eq!(root, before);
        root.append(b"original").unwrap();
        records.push(b"original".to_vec());
        assert_eq!(root.checkpoint(), reference_root(&p, &records));
        *records.last_mut().unwrap() = b"fork".to_vec();
        assert_eq!(fork.checkpoint(), reference_root(&p, &records));
        assert_ne!(fork.checkpoint(), root.checkpoint());
        let other = parameters(&[2, 2, 4], 7111);
        let other_key = ForestAppendKey::from_parameters(&other);
        let mut other_root = ForestAccumulator::new(&other_key);
        for record in &records {
            other_root.append(record).unwrap();
        }
        assert_ne!(other_root.checkpoint().context, fork.checkpoint().context);
        assert_ne!(other_root.checkpoint().root, fork.checkpoint().root);
    }
}
