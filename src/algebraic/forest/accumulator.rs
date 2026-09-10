//! Root reconstruction from a complete, ordered record stream.
//!
//! This is not a succinct proof verifier: it consumes every appended record.
//! It retains only current carry state and cannot generate historical proofs.
use super::{Checkpoint, checkpoint, empty_frontier, frontier_hash, join};
use crate::algebraic::{
    Commitment,
    general_log::{GeneralParameters, child_scalar, record_scalar},
};
use crate::{Error, Result, ensure, hash};
use ark_bls12_381::G1Projective;
use ark_ec::CurveGroup;
use ark_ff::Zero;
use std::sync::Arc;

#[derive(Debug, PartialEq, Eq)]
struct AppendParameters {
    bases: Vec<Vec<Commitment>>,
    capacities: Vec<u64>,
    context: hash::Hash,
    points: usize,
}

/// Public bases for reconstructing the same roots as [`super::ForestLog`].
///
/// Derivation copies sum(B_l) existing Lagrange-basis points; no new setup
/// powers or assumption are introduced. Unlike the ordinary O(h) verifier key,
/// this key stores the commitment bases. Clones share immutable parameters and
/// take constant additional space.
/// Setup authentication and secrecy requirements are inherited from the supplied
/// `GeneralParameters`; extracting these bases does not establish their provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestAppendKey {
    inner: Arc<AppendParameters>,
}
impl ForestAppendKey {
    pub fn from_parameters(parameters: &GeneralParameters) -> Self {
        let bases: Vec<Vec<_>> = parameters
            .levels
            .iter()
            .map(|level| {
                (0..level.capacity())
                    .map(|slot| level.basis(slot))
                    .collect()
            })
            .collect();
        let points = bases.iter().map(Vec::len).sum();
        Self {
            inner: Arc::new(AppendParameters {
                bases,
                capacities: parameters.capacities.clone(),
                context: hash::tagged(b"completed-child-forest/v1", &[&parameters.context]),
                points,
            }),
        }
    }
    pub fn capacity(&self) -> u64 {
        *self
            .inner
            .capacities
            .last()
            .expect("validated nonempty hierarchy")
    }
    pub fn height(&self) -> usize {
        self.inner.bases.len()
    }
    /// Retained group elements, excluding allocation metadata and context bytes.
    pub fn retained_group_elements(&self) -> usize {
        self.inner.points
    }
}

/// Actual carry work performed by a root accumulator, excluding key derivation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AppendWork {
    pub commitment_updates: u128,
    pub last_commitment_updates: usize,
}

/// Reconstructs forest checkpoints with O(h) mutable state and no record archive.
///
/// Each append updates only a carry prefix. With T_l equal to the product of
/// widths below level l, n appends perform sum_l floor(n/T_l) < 2n commitment
/// updates. Root publication is included; one append may still visit h levels.
/// These are arithmetic bounds, not strict wall-clock or allocator guarantees.
///
/// Cloning copies O(h) mutable state and shares the append key. An auditor can
/// advance a clone, compare its checkpoint with a claimed endpoint, and keep it
/// only after all checks succeed. Such a batch audit costs the O(h) clone as well
/// as processing its records. The application must pin the expected context and
/// authenticate the initial state; this object provides no network attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestAccumulator {
    key: ForestAppendKey,
    size: u64,
    commitments: Vec<G1Projective>,
    counts: Vec<usize>,
    prefixes: Vec<hash::Hash>,
    current: Checkpoint,
    work: AppendWork,
}
impl ForestAccumulator {
    pub fn new(key: &ForestAppendKey) -> Self {
        let empty = empty_frontier(&key.inner.context);
        Self {
            key: key.clone(),
            size: 0,
            commitments: vec![G1Projective::zero(); key.height()],
            counts: vec![0; key.height()],
            prefixes: vec![empty; key.height() + 1],
            current: checkpoint(key.inner.context, 0, empty),
            work: AppendWork::default(),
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
    pub fn work(&self) -> AppendWork {
        self.work
    }
    /// Working group elements only; the shared append key is counted separately.
    pub fn retained_group_elements(&self) -> usize {
        self.commitments.len()
    }

    /// Appends a record and returns its zero-based source position.
    /// Capacity rejection leaves the complete accumulator state unchanged.
    pub fn append(&mut self, record: &[u8]) -> Result<u64> {
        ensure(
            self.size < self.key.capacity(),
            "forest accumulator is full",
        )?;
        let index = self.size;
        let mut value = record_scalar(index, record);
        self.work.last_commitment_updates = 0;
        for level in 0..self.key.height() {
            let bases = &self.key.inner.bases[level];
            self.commitments[level] += bases[self.counts[level]] * value;
            self.counts[level] += 1;
            self.work.commitment_updates += 1;
            self.work.last_commitment_updates += 1;
            let commitment = self.commitments[level].into_affine();
            if self.counts[level] < bases.len() || level + 1 == self.key.height() {
                let encoded = frontier_hash(
                    &self.key.inner.context,
                    level,
                    self.counts[level],
                    &commitment,
                );
                let folded = join(&self.prefixes[level + 1], &encoded);
                self.prefixes[..=level].fill(folded);
                self.size += 1;
                self.current = checkpoint(self.key.inner.context, self.size, folded);
                return Ok(index);
            }
            self.commitments[level] = G1Projective::zero();
            self.counts[level] = 0;
            value = child_scalar(level, self.key.inner.capacities[level], &commitment);
        }
        // The validated capacity and top-level stopping rule make this unreachable.
        Err(Error("invalid forest accumulator state"))
    }
}
