//! Experimental general ordered log with an increasing-arity KZG hierarchy.
//!
//! Supports arbitrary historical positions and prefix endpoints. The implementation
//! is a candidate for evaluation, not an established SOTA construction. It has a
//! fixed capacity, historical-cache costs, and experimental trusted parameters.
use super::{prefix::*, setup::PublicPowers, *};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub size: u64,
    pub root: Commitment,
    pub context: Hash,
}

#[derive(Clone, Debug)]
pub struct InclusionStep {
    pub child: Option<Commitment>,
    pub opening: OpeningProof,
}

#[derive(Clone, Debug, Default)]
pub struct InclusionProof {
    pub steps: Vec<InclusionStep>,
}

impl InclusionProof {
    pub fn logical_bytes(&self) -> usize {
        self.steps
            .iter()
            .map(|s| 48 + usize::from(s.child.is_some()) * 48)
            .sum()
    }
}

#[derive(Clone, Debug)]
pub struct BoundaryPair {
    pub old: Commitment,
    pub new: Commitment,
    pub old_opening: OpeningProof,
    pub new_opening: OpeningProof,
}

#[derive(Clone, Debug)]
pub struct ConsistencyStep {
    pub prefix: PrefixProof,
    pub boundary: Option<BoundaryPair>,
}

#[derive(Clone, Debug, Default)]
pub struct ConsistencyProof {
    pub steps: Vec<ConsistencyStep>,
}

impl ConsistencyProof {
    pub fn logical_bytes(&self) -> usize {
        self.steps
            .iter()
            .map(|s| s.prefix.logical_bytes() + 1 + usize::from(s.boundary.is_some()) * (4 * 48))
            .sum()
    }
}

pub struct GeneralParameters {
    pub(super) levels: Vec<PrefixParameters>,
    pub(super) capacities: Vec<u64>,
    pub(super) context: Hash,
}

impl GeneralParameters {
    /// Local experiment only. Heights 1..=5 give capacities 2, 4, 16, 256, 65536.
    /// No capacity expansion or production parameter importer is implemented.
    pub fn insecure_test_setup(
        height: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        ensure((1..=5).contains(&height), "unsupported experimental height")?;
        let mut widths = Vec::with_capacity(height);
        let mut previous = 1usize;
        for level in 0..height {
            let width = if level == 0 { 2 } else { previous };
            widths.push(width);
            previous *= width;
        }
        Self::insecure_test_setup_with_widths(&widths, rng)
    }

    /// Local experiment with explicit leaf-to-root branching factors.
    /// Widths are powers of two in 2..=256; total capacity must fit in u64.
    /// Different schedules expose the proof-depth / cache-space tradeoff.
    pub fn insecure_test_setup_with_widths(
        widths: &[usize],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        Self::validate_widths(widths)?;
        let mut levels = Vec::new();
        for &width in widths {
            levels.push(PrefixParameters::insecure_test_setup(width, rng)?);
        }
        Self::from_prefix_parameters(levels)
    }

    /// Use one primary SRS and one independently generated authentication SRS
    /// across the hierarchy. This enables randomized equation batching.
    /// Provenance, authentication, and trapdoor secrecy remain external requirements.
    pub fn from_shared_powers(
        widths: &[usize],
        primary: &PublicPowers,
        authentication: &PublicPowers,
    ) -> Result<Self> {
        Self::validate_widths(widths)?;
        let largest = *widths.iter().max().expect("validated nonempty widths");
        ensure(
            primary.degree() >= largest && authentication.degree() >= largest,
            "insufficient shared-powers degree",
        )?;
        let levels = widths
            .iter()
            .map(|width| PrefixParameters::from_public_powers(*width, primary, authentication))
            .collect::<Result<Vec<_>>>()?;
        Self::from_prefix_parameters(levels)
    }

    /// Linear retained prefix-update parameters. Completed-child forests keep
    /// their query bounds; arbitrary active-child prefix corrections in the
    /// original hierarchy can take O(B) work with this optional representation.
    pub fn from_shared_powers_compact(
        widths: &[usize],
        primary: &PublicPowers,
        authentication: &PublicPowers,
    ) -> Result<Self> {
        Self::validate_widths(widths)?;
        let levels = widths
            .iter()
            .map(|width| {
                PrefixParameters::from_public_powers_compact(*width, primary, authentication)
            })
            .collect::<Result<Vec<_>>>()?;
        Self::from_prefix_parameters(levels)
    }

    fn validate_widths(widths: &[usize]) -> Result<()> {
        ensure(!widths.is_empty(), "empty experimental hierarchy")?;
        let mut checked_capacity = 1u64;
        for &width in widths {
            ensure(
                (2..=256).contains(&width) && width.is_power_of_two(),
                "unsupported experimental width",
            )?;
            checked_capacity = checked_capacity
                .checked_mul(width as u64)
                .ok_or(Error("experimental capacity overflow"))?;
        }
        Ok(())
    }

    /// Assemble leaf-to-root parameters derived from caller-authenticated powers.
    /// Their source provenance and independence requirements remain the caller's
    /// responsibility. The resulting context binds their order and dimensions.
    pub fn from_prefix_parameters(levels: Vec<PrefixParameters>) -> Result<Self> {
        ensure(!levels.is_empty(), "empty experimental hierarchy")?;
        let mut capacities = Vec::new();
        let mut previous = 1u64;
        let mut identifiers = Vec::new();
        for p in &levels {
            identifiers.extend_from_slice(&p.verifier_key().context());
            previous = previous
                .checked_mul(p.capacity() as u64)
                .ok_or(Error("experimental capacity overflow"))?;
            capacities.push(previous);
        }
        let context = hash::tagged(b"experimental-general-log", &[&identifiers]);
        Ok(Self {
            levels,
            capacities,
            context,
        })
    }

    pub fn capacity(&self) -> u64 {
        *self.capacities.last().expect("nonempty levels")
    }

    pub fn height(&self) -> usize {
        self.levels.len()
    }

    pub fn quotient_table_points(&self) -> usize {
        self.levels
            .iter()
            .map(PrefixParameters::quotient_table_points)
            .sum()
    }

    /// Optional prover-only acceleration. Adds sum B_l^2 public G1 points;
    /// verifier keys, checkpoint contexts, and proof encodings stay identical.
    pub fn precompute_opening_updates(&mut self) {
        for level in &mut self.levels {
            level.precompute_opening_updates();
        }
    }

    pub fn opening_update_table_points(&self) -> usize {
        self.levels
            .iter()
            .map(PrefixParameters::opening_update_table_points)
            .sum()
    }

    pub fn verifier_key(&self) -> LogVerifier {
        LogVerifier {
            levels: self
                .levels
                .iter()
                .map(PrefixParameters::verifier_key)
                .collect(),
            capacities: self.capacities.clone(),
            context: self.context,
        }
    }
}

pub(super) fn record_scalar(index: u64, value: &[u8]) -> Fr {
    let mut bytes = b"ATS/general-log-laboratory/record/v1\0".to_vec();
    bytes.extend_from_slice(&index.to_be_bytes());
    bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
    bytes.extend_from_slice(value);
    scalar(&bytes)
}

pub(super) fn child_scalar(level: usize, used: u64, commitment: &Commitment) -> Fr {
    let mut bytes = b"ATS/general-log-laboratory/child/v1\0".to_vec();
    bytes.extend_from_slice(&(level as u64).to_be_bytes());
    bytes.extend_from_slice(&used.to_be_bytes());
    commitment
        .serialize_compressed(&mut bytes)
        .expect("Vec serialization");
    scalar(&bytes)
}

#[derive(Clone, Copy)]
struct NodeState {
    boundary: Boundary,
    commitment: Commitment,
}

struct Node<'a> {
    parameters: &'a GeneralParameters,
    level: usize,
    size: u64,
    commitment: Commitment,
    frozen: FrozenNode<'a>,
    children: Vec<Node<'a>>,
}

impl<'a> Node<'a> {
    fn new(parameters: &'a GeneralParameters, level: usize) -> Self {
        Self {
            parameters,
            level,
            size: 0,
            commitment: Commitment::zero(),
            frozen: FrozenNode::new(&parameters.levels[level]),
            // Initial partial-path storage is charged to log construction.
            children: if level == 0 {
                Vec::new()
            } else {
                vec![Self::new(parameters, level - 1)]
            },
        }
    }

    fn capacity(&self) -> u64 {
        self.parameters.capacities[self.level]
    }

    fn child_capacity(&self) -> u64 {
        if self.level == 0 {
            1
        } else {
            self.parameters.capacities[self.level - 1]
        }
    }

    fn append(&mut self, value: Fr) -> Result<()> {
        ensure(self.size < self.capacity(), "experimental log is full")?;
        let active;
        if self.level == 0 {
            self.frozen.freeze(value)?;
            active = None;
        } else {
            let index = (self.size / self.child_capacity()) as usize;
            if index == self.children.len() {
                self.children
                    .push(Node::new(self.parameters, self.level - 1));
            }
            let child = &mut self.children[index];
            child.append(value)?;
            let digest = child_scalar(child.level, child.size, &child.commitment);
            if child.size == child.capacity() {
                self.frozen.freeze(digest)?;
                active = None;
            } else {
                active = Some(digest);
            }
        }
        self.size += 1;
        self.commitment = self.frozen.commitment(Boundary {
            completed: self.frozen.len(),
            active,
        })?;
        Ok(())
    }

    // There is at most one partially occupied node at each level. Collect it once
    // so historical query traversal does not accidentally become O(height^2).
    fn collect_boundary(&self, used: u64, states: &mut [Option<NodeState>]) -> Result<NodeState> {
        ensure(used <= self.size, "future node state")?;
        let width = self.child_capacity();
        let completed = (used / width) as usize;
        let remaining = used % width;
        let active = if remaining == 0 {
            None
        } else {
            let child = self.children[completed].collect_boundary(remaining, states)?;
            Some(child_scalar(self.level - 1, remaining, &child.commitment))
        };
        let boundary = Boundary { completed, active };
        let commitment = if used == self.size {
            self.commitment
        } else {
            self.frozen.commitment(boundary)?
        };
        let state = NodeState {
            boundary,
            commitment,
        };
        states[self.level] = Some(state);
        Ok(state)
    }

    fn state(&self, used: u64, states: &[Option<NodeState>]) -> NodeState {
        if used == self.capacity() {
            NodeState {
                boundary: Boundary {
                    completed: self.frozen.len(),
                    active: None,
                },
                commitment: self.commitment,
            }
        } else {
            states[self.level].expect("partial boundary was collected")
        }
    }

    fn inclusion(
        &self,
        index: u64,
        used: u64,
        states: &[Option<NodeState>],
        out: &mut InclusionProof,
    ) -> Result<()> {
        let width = self.child_capacity();
        let slot = (index / width) as usize;
        let opening = self.frozen.open(self.state(used, states).boundary, slot)?;
        if self.level == 0 {
            out.steps.push(InclusionStep {
                child: None,
                opening,
            });
        } else {
            let child_size = (used - slot as u64 * width).min(width);
            let child = &self.children[slot];
            let commitment = child.state(child_size, states).commitment;
            out.steps.push(InclusionStep {
                child: Some(commitment),
                opening,
            });
            child.inclusion(index % width, child_size, states, out)?;
        }
        Ok(())
    }

    fn consistency(
        &self,
        old: u64,
        new: u64,
        old_states: &[Option<NodeState>],
        new_states: &[Option<NodeState>],
        out: &mut ConsistencyProof,
    ) -> Result<()> {
        if old == 0 || old == new {
            return Ok(());
        }
        let width = self.child_capacity();
        let preserved = (old / width) as usize;
        let old_state = self.state(old, old_states);
        let new_state = self.state(new, new_states);
        let prefix = self
            .frozen
            .prove_prefix(old_state.boundary, new_state.boundary, preserved)?;
        let remaining = old % width;
        if remaining == 0 {
            out.steps.push(ConsistencyStep {
                prefix,
                boundary: None,
            });
        } else {
            let child = &self.children[preserved];
            let new_child_size = (new - preserved as u64 * width).min(width);
            let pair = BoundaryPair {
                old: child.state(remaining, old_states).commitment,
                new: child.state(new_child_size, new_states).commitment,
                old_opening: self.frozen.open(old_state.boundary, preserved)?,
                new_opening: self.frozen.open(new_state.boundary, preserved)?,
            };
            out.steps.push(ConsistencyStep {
                prefix,
                boundary: Some(pair),
            });
            child.consistency(remaining, new_child_size, old_states, new_states, out)?;
        }
        Ok(())
    }

    fn retained_group_elements(&self) -> usize {
        1 + self.frozen.retained_group_elements()
            + self
                .children
                .iter()
                .map(Self::retained_group_elements)
                .sum::<usize>()
    }
}

pub struct ExperimentalLog<'a> {
    parameters: &'a GeneralParameters,
    root: Node<'a>,
    records: Vec<Vec<u8>>,
}

impl<'a> ExperimentalLog<'a> {
    pub fn new(parameters: &'a GeneralParameters) -> Self {
        Self {
            parameters,
            root: Node::new(parameters, parameters.height() - 1),
            records: Vec::new(),
        }
    }
    pub fn len(&self) -> u64 {
        self.root.size
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn retained_group_elements(&self) -> usize {
        self.root.retained_group_elements()
    }
    pub fn append(&mut self, value: &[u8]) -> Result<u64> {
        let index = self.len();
        self.root.append(record_scalar(index, value))?;
        self.records.push(value.to_vec());
        Ok(index)
    }
    pub fn record(&self, index: u64) -> Result<&[u8]> {
        ensure(index < self.len(), "record index outside log")?;
        Ok(&self.records[index as usize])
    }
    pub fn checkpoint(&self) -> Checkpoint {
        Checkpoint {
            size: self.len(),
            root: self.root.commitment,
            context: self.parameters.context,
        }
    }
    pub fn checkpoint_at(&self, size: u64) -> Result<Checkpoint> {
        let mut states = vec![None; self.parameters.height()];
        let state = self.root.collect_boundary(size, &mut states)?;
        Ok(Checkpoint {
            size,
            root: state.commitment,
            context: self.parameters.context,
        })
    }
    pub fn prove_inclusion(&self, index: u64, size: u64) -> Result<InclusionProof> {
        ensure(
            index < size && size <= self.len(),
            "invalid experimental inclusion range",
        )?;
        let mut states = vec![None; self.parameters.height()];
        self.root.collect_boundary(size, &mut states)?;
        let mut proof = InclusionProof::default();
        self.root.inclusion(index, size, &states, &mut proof)?;
        Ok(proof)
    }
    pub fn prove_consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        ensure(
            old <= new && new <= self.len(),
            "invalid experimental prefix range",
        )?;
        let mut old_states = vec![None; self.parameters.height()];
        let mut new_states = vec![None; self.parameters.height()];
        self.root.collect_boundary(old, &mut old_states)?;
        self.root.collect_boundary(new, &mut new_states)?;
        let mut proof = ConsistencyProof::default();
        self.root
            .consistency(old, new, &old_states, &new_states, &mut proof)?;
        Ok(proof)
    }
}

#[derive(Clone)]
pub struct LogVerifier {
    levels: Vec<PrefixVerifier>,
    capacities: Vec<u64>,
    context: Hash,
}

enum NodeCheck<'a> {
    Opening {
        level: usize,
        commitment: &'a Commitment,
        index: usize,
        value: Fr,
        proof: &'a OpeningProof,
    },
    Prefix {
        level: usize,
        old: &'a Commitment,
        new: &'a Commitment,
        preserved: usize,
        proof: &'a PrefixProof,
    },
}

impl NodeCheck<'_> {
    fn verify(self, levels: &[PrefixVerifier]) -> Result<()> {
        match self {
            Self::Opening {
                level,
                commitment,
                index,
                value,
                proof,
            } => levels[level].verify_opening(commitment, index, value, proof),
            Self::Prefix {
                level,
                old,
                new,
                preserved,
                proof,
            } => levels[level].verify_prefix(old, new, preserved, proof),
        }
    }

    fn queue(self, levels: &[PrefixVerifier], batch: &mut EquationBatch) -> Result<()> {
        match self {
            Self::Opening {
                level,
                commitment,
                index,
                value,
                proof,
            } => batch.opening(&levels[level], commitment, index, value, proof),
            Self::Prefix {
                level,
                old,
                new,
                preserved,
                proof,
            } => batch.prefix(&levels[level], old, new, preserved, proof),
        }
    }
}

impl LogVerifier {
    fn validate(&self, checkpoint: &Checkpoint) -> Result<()> {
        ensure(
            checkpoint.context == self.context,
            "experimental parameter context differs",
        )?;
        ensure(
            checkpoint.size <= *self.capacities.last().expect("nonempty levels"),
            "checkpoint exceeds capacity",
        )?;
        ensure(valid_g1(&checkpoint.root), "invalid checkpoint point")?;
        ensure(
            checkpoint.size != 0 || checkpoint.root.is_zero(),
            "invalid experimental empty root",
        )
    }

    pub fn verify_inclusion(
        &self,
        checkpoint: &Checkpoint,
        index: u64,
        value: &[u8],
        proof: &InclusionProof,
    ) -> Result<()> {
        self.inspect_inclusion(checkpoint, index, value, proof, |check| {
            check.verify(&self.levels)
        })
    }

    /// Batch the unchanged inclusion proof using fresh private verifier coins.
    /// Requires shared primary powers. A fixed invalid equation batch accepts
    /// with probability at most 1/p. Never use publicly predictable verifier coins.
    pub fn verify_inclusion_batched(
        &self,
        checkpoint: &Checkpoint,
        index: u64,
        value: &[u8],
        proof: &InclusionProof,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<()> {
        let mut batch = EquationBatch::new(&self.levels[0]);
        self.inspect_inclusion(checkpoint, index, value, proof, |check| {
            check.queue(&self.levels, &mut batch)
        })?;
        batch.verify(rng)
    }

    fn inspect_inclusion(
        &self,
        checkpoint: &Checkpoint,
        index: u64,
        value: &[u8],
        proof: &InclusionProof,
        mut check: impl FnMut(NodeCheck<'_>) -> Result<()>,
    ) -> Result<()> {
        self.validate(checkpoint)?;
        ensure(
            index < checkpoint.size,
            "index outside experimental checkpoint",
        )?;
        ensure(
            proof.steps.len() == self.levels.len(),
            "incorrect experimental inclusion depth",
        )?;
        let mut commitment = checkpoint.root;
        let mut used = checkpoint.size;
        let mut position = index;
        for (level, step) in (0..self.levels.len()).rev().zip(&proof.steps) {
            let width = if level == 0 {
                1
            } else {
                self.capacities[level - 1]
            };
            let slot = (position / width) as usize;
            if level == 0 {
                ensure(step.child.is_none(), "unexpected child at leaf level")?;
                check(NodeCheck::Opening {
                    level,
                    commitment: &commitment,
                    index: slot,
                    value: record_scalar(index, value),
                    proof: &step.opening,
                })?;
            } else {
                let child = step.child.ok_or(Error("missing inclusion child"))?;
                ensure(valid_g1(&child), "invalid inclusion child point")?;
                let child_size = (used - slot as u64 * width).min(width);
                check(NodeCheck::Opening {
                    level,
                    commitment: &commitment,
                    index: slot,
                    value: child_scalar(level - 1, child_size, &child),
                    proof: &step.opening,
                })?;
                commitment = child;
                used = child_size;
                position %= width;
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
        self.inspect_consistency(old, new, proof, |check| check.verify(&self.levels))
    }

    /// Batch all ordinary, divisor-authentication, and prefix equations.
    /// Fresh private verifier coins are required after the complete proof is fixed.
    /// Canonical empty/equal transitions are checked without probabilistic equations.
    pub fn verify_consistency_batched(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<()> {
        let mut batch = EquationBatch::new(&self.levels[0]);
        self.inspect_consistency(old, new, proof, |check| {
            check.queue(&self.levels, &mut batch)
        })?;
        batch.verify(rng)
    }

    fn inspect_consistency(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
        mut check: impl FnMut(NodeCheck<'_>) -> Result<()>,
    ) -> Result<()> {
        self.validate(old)?;
        self.validate(new)?;
        ensure(old.size <= new.size, "experimental checkpoint rollback")?;
        if old.size == new.size {
            ensure(proof.steps.is_empty(), "noncanonical equal-size proof")?;
            return ensure(old == new, "equal-size checkpoints differ");
        }
        if old.size == 0 {
            return ensure(proof.steps.is_empty(), "noncanonical genesis extension");
        }
        ensure(
            proof.steps.len() <= self.levels.len(),
            "oversized experimental consistency proof",
        )?;
        let mut old_size = old.size;
        let mut new_size = new.size;
        let mut a = old.root;
        let mut b = new.root;
        let mut steps = proof.steps.iter();
        for level in (0..self.levels.len()).rev() {
            let step = steps
                .next()
                .ok_or(Error("truncated experimental consistency proof"))?;
            let width = if level == 0 {
                1
            } else {
                self.capacities[level - 1]
            };
            let preserved = (old_size / width) as usize;
            check(NodeCheck::Prefix {
                level,
                old: &a,
                new: &b,
                preserved,
                proof: &step.prefix,
            })?;
            let remaining = old_size % width;
            if remaining == 0 {
                ensure(step.boundary.is_none(), "unexpected partial child")?;
                return ensure(
                    steps.next().is_none(),
                    "trailing experimental consistency proof",
                );
            }
            let pair = step
                .boundary
                .as_ref()
                .ok_or(Error("missing partial child"))?;
            ensure(
                valid_g1(&pair.old) && valid_g1(&pair.new),
                "invalid boundary child point",
            )?;
            let new_child_size = (new_size - preserved as u64 * width).min(width);
            check(NodeCheck::Opening {
                level,
                commitment: &a,
                index: preserved,
                value: child_scalar(level - 1, remaining, &pair.old),
                proof: &pair.old_opening,
            })?;
            check(NodeCheck::Opening {
                level,
                commitment: &b,
                index: preserved,
                value: child_scalar(level - 1, new_child_size, &pair.new),
                proof: &pair.new_opening,
            })?;
            a = pair.old;
            b = pair.new;
            old_size = remaining;
            new_size = new_child_size;
        }
        Err(Error("unterminated experimental consistency proof"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    struct NoCoins;
    impl RngCore for NoCoins {
        fn next_u32(&mut self) -> u32 {
            panic!("unexpected verifier randomness")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("unexpected verifier randomness")
        }
        fn fill_bytes(&mut self, _: &mut [u8]) {
            panic!("unexpected verifier randomness")
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), rand::Error> {
            panic!("unexpected verifier randomness")
        }
    }
    impl CryptoRng for NoCoins {}

    fn reference(
        p: &GeneralParameters,
        level: usize,
        start: usize,
        records: &[Vec<u8>],
    ) -> Commitment {
        let width = if level == 0 {
            1
        } else {
            p.capacities[level - 1] as usize
        };
        let mut values = Vec::new();
        let mut bases = Vec::new();
        for slot in 0..p.levels[level].capacity() {
            let index = start + slot * width;
            let used = records.len().saturating_sub(index).min(width);
            values.push(if used == 0 {
                Fr::zero()
            } else if level == 0 {
                record_scalar(index as u64, &records[index])
            } else {
                child_scalar(
                    level - 1,
                    used as u64,
                    &reference(p, level - 1, index, records),
                )
            });
            bases.push(p.levels[level].basis(slot));
        }
        G1Projective::msm_unchecked(&bases, &values).into_affine()
    }

    #[test]
    fn all_small_historical_endpoints_match_independent_commitments() {
        let p = GeneralParameters::insecure_test_setup(3, &mut StdRng::seed_from_u64(801)).unwrap();
        let vk = p.verifier_key();
        let mut log = ExperimentalLog::new(&p);
        let records: Vec<_> = (0..16u8).map(|i| vec![i; (i % 5) as usize]).collect();
        let mut checkpoints = vec![log.checkpoint()];
        for (i, record) in records.iter().enumerate() {
            assert_eq!(log.append(record).unwrap(), i as u64);
            assert_eq!(log.checkpoint().root, reference(&p, 2, 0, &records[..=i]));
            checkpoints.push(log.checkpoint());
        }
        let unchanged = log.checkpoint();
        assert!(log.append(b"overflow").is_err());
        assert_eq!(unchanged, log.checkpoint());
        let mut inclusions = Vec::new();
        let mut consistency = Vec::new();
        for n in 0..=16u64 {
            assert_eq!(log.checkpoint_at(n).unwrap(), checkpoints[n as usize]);
            if n > 0 {
                for i in [0, n / 2, n - 1] {
                    inclusions.push((
                        checkpoints[n as usize],
                        i,
                        records[i as usize].clone(),
                        log.prove_inclusion(i, n).unwrap(),
                    ));
                }
            }
            for m in 0..=n {
                consistency.push((
                    checkpoints[m as usize],
                    checkpoints[n as usize],
                    log.prove_consistency(m, n).unwrap(),
                ));
            }
        }
        drop(log);
        drop(p);
        for (cp, i, value, proof) in inclusions {
            vk.verify_inclusion(&cp, i, &value, &proof).unwrap();
        }
        for (old, new, proof) in consistency {
            vk.verify_consistency(&old, &new, &proof).unwrap();
        }
    }

    #[test]
    fn malformed_paths_and_altered_histories_are_rejected() {
        let p = GeneralParameters::insecure_test_setup(3, &mut StdRng::seed_from_u64(802)).unwrap();
        let vk = p.verifier_key();
        let mut log = ExperimentalLog::new(&p);
        let mut changed = ExperimentalLog::new(&p);
        for i in 0..13u8 {
            log.append(&[i]).unwrap();
            changed.append(&[if i == 0 { 99 } else { i }]).unwrap();
        }
        let cp = log.checkpoint();
        let inclusion = log.prove_inclusion(0, 13).unwrap();
        assert!(vk.verify_inclusion(&cp, 0, b"wrong", &inclusion).is_err());
        assert!(vk.verify_inclusion(&cp, 1, &[0], &inclusion).is_err());
        let mut short = inclusion.clone();
        short.steps.pop();
        assert!(vk.verify_inclusion(&cp, 0, &[0], &short).is_err());
        let old = log.checkpoint_at(7).unwrap();
        let proof = log.prove_consistency(7, 13).unwrap();
        assert!(
            vk.verify_consistency(&old, &changed.checkpoint(), &proof)
                .is_err()
        );
        assert!(vk.verify_consistency(&cp, &old, &proof).is_err());
        let mut extra = proof.clone();
        extra.steps.push(extra.steps[0].clone());
        assert!(vk.verify_consistency(&old, &cp, &extra).is_err());
        let mut short = proof;
        short.steps.pop();
        assert!(vk.verify_consistency(&old, &cp, &short).is_err());
        let mut invalid = cp;
        invalid.context[0] ^= 1;
        assert!(vk.verify_inclusion(&invalid, 0, &[0], &inclusion).is_err());
        invalid = cp;
        invalid.size = 0;
        assert!(
            vk.verify_consistency(&invalid, &invalid, &ConsistencyProof::default())
                .is_err()
        );
        assert!(log.prove_inclusion(13, 13).is_err());
        assert!(log.checkpoint_at(14).is_err());
    }

    #[test]
    fn unequal_width_schedules_preserve_historical_semantics() {
        let primary =
            PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(805)).unwrap();
        let authentication =
            PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(806)).unwrap();
        let mut coins = StdRng::seed_from_u64(807);
        for widths in [&[2usize, 4][..], &[4, 2], &[2, 2, 2]] {
            let p =
                GeneralParameters::from_shared_powers(widths, &primary, &authentication).unwrap();
            let vk = p.verifier_key();
            let mut log = ExperimentalLog::new(&p);
            let records: Vec<_> = (0..8u8).map(|i| vec![i; 1 + i as usize]).collect();
            let mut checkpoints = vec![log.checkpoint()];
            for (i, record) in records.iter().enumerate() {
                log.append(record).unwrap();
                assert_eq!(
                    log.checkpoint().root,
                    reference(&p, widths.len() - 1, 0, &records[..=i])
                );
                checkpoints.push(log.checkpoint());
            }
            for n in 0..=8 {
                let cp = log.checkpoint_at(n).unwrap();
                assert_eq!(cp, checkpoints[n as usize]);
                for i in 0..n {
                    let proof = log.prove_inclusion(i, n).unwrap();
                    vk.verify_inclusion(&cp, i, &records[i as usize], &proof)
                        .unwrap();
                    vk.verify_inclusion_batched(&cp, i, &records[i as usize], &proof, &mut coins)
                        .unwrap();
                }
                for m in 0..=n {
                    let proof = log.prove_consistency(m, n).unwrap();
                    vk.verify_consistency(&checkpoints[m as usize], &cp, &proof)
                        .unwrap();
                    vk.verify_consistency_batched(
                        &checkpoints[m as usize],
                        &cp,
                        &proof,
                        &mut coins,
                    )
                    .unwrap();
                }
            }
        }
        for invalid in [&[][..], &[1], &[3], &[512], &[256; 8]] {
            assert!(
                GeneralParameters::insecure_test_setup_with_widths(
                    invalid,
                    &mut StdRng::seed_from_u64(804),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn shared_key_batches_preserve_all_small_histories_and_reject_bad_equations() {
        let primary =
            PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(1401)).unwrap();
        let authentication =
            PublicPowers::insecure_test_setup(4, &mut StdRng::seed_from_u64(1402)).unwrap();
        let p =
            GeneralParameters::from_shared_powers(&[2, 2, 2], &primary, &authentication).unwrap();
        let vk = p.verifier_key();
        let mut log = ExperimentalLog::new(&p);
        let records: Vec<_> = (0..8u8).map(|i| vec![i; 1 + i as usize]).collect();
        for (i, record) in records.iter().enumerate() {
            log.append(record).unwrap();
            assert_eq!(log.checkpoint().root, reference(&p, 2, 0, &records[..=i]));
        }
        let mut inclusions = Vec::new();
        let mut consistency = Vec::new();
        for n in 0..=8 {
            let cp = log.checkpoint_at(n).unwrap();
            for i in 0..n {
                inclusions.push((cp, i, log.prove_inclusion(i, n).unwrap()));
            }
            for m in 0..=n {
                consistency.push((
                    log.checkpoint_at(m).unwrap(),
                    cp,
                    log.prove_consistency(m, n).unwrap(),
                ));
            }
        }
        let old = log.checkpoint_at(3).unwrap();
        let new = log.checkpoint_at(7).unwrap();
        let proof = log.prove_consistency(3, 7).unwrap();
        let inclusion = log.prove_inclusion(0, 7).unwrap();
        drop(log);
        drop(p);
        drop(primary);
        drop(authentication);
        // Test-only coins; production callers must use fresh private randomness.
        let mut coins = StdRng::seed_from_u64(1403);
        for (cp, i, proof) in inclusions {
            vk.verify_inclusion(&cp, i, &records[i as usize], &proof)
                .unwrap();
            vk.verify_inclusion_batched(&cp, i, &records[i as usize], &proof, &mut coins)
                .unwrap();
        }
        for (a, b, proof) in consistency {
            vk.verify_consistency(&a, &b, &proof).unwrap();
            vk.verify_consistency_batched(&a, &b, &proof, &mut coins)
                .unwrap();
        }
        assert!(
            vk.verify_inclusion_batched(&new, 0, b"different", &inclusion, &mut coins)
                .is_err()
        );
        let mut short = inclusion.clone();
        short.steps.pop();
        assert!(
            vk.verify_inclusion_batched(&new, 0, &records[0], &short, &mut NoCoins)
                .is_err()
        );
        assert!(
            vk.verify_inclusion_batched(&new, 7, &records[0], &inclusion, &mut NoCoins)
                .is_err()
        );
        vk.verify_consistency_batched(&new, &new, &ConsistencyProof::default(), &mut NoCoins)
            .unwrap();
        for defect in 0..3 {
            let mut bad = proof.clone();
            if defect == 2 {
                let pair = bad.steps[0].boundary.as_mut().unwrap();
                pair.old_opening.witness =
                    (pair.old_opening.witness.into_group() + G1Affine::generator()).into_affine();
            } else {
                let PrefixProof::Proper(inner) = &mut bad.steps[1].prefix else {
                    panic!("expected proper prefix")
                };
                let point = if defect == 0 {
                    &mut inner.quotient
                } else {
                    &mut inner.authentication.witness
                };
                *point = (point.into_group() + G1Affine::generator()).into_affine();
            }
            assert!(vk.verify_consistency(&old, &new, &bad).is_err());
            assert!(
                vk.verify_consistency_batched(&old, &new, &bad, &mut coins)
                    .is_err()
            );
        }
        let separate = GeneralParameters::insecure_test_setup_with_widths(
            &[2, 2, 2],
            &mut StdRng::seed_from_u64(1404),
        )
        .unwrap();
        let mut log = ExperimentalLog::new(&separate);
        log.append(b"one").unwrap();
        let cp = log.checkpoint();
        let proof = log.prove_inclusion(0, 1).unwrap();
        let vk = separate.verifier_key();
        vk.verify_inclusion(&cp, 0, b"one", &proof).unwrap();
        assert!(
            vk.verify_inclusion_batched(&cp, 0, b"one", &proof, &mut NoCoins)
                .is_err()
        );
    }
}
