//! Experimental composition of finite-capacity forests into growing epochs.
//!
//! Epoch capacities are 2, 4, 16, 256, ... . Completed roots form a hash chain;
//! no old records or witnesses are rebuilt when the next epoch starts. With
//! suitable inner schedules, the number of epochs and inner proof heights are
//! O(log log n). This does not create new SRS powers or key-query certificates.
//! Callers must provision trusted parameters for each epoch before using it.
//! Verifier storage includes every registered epoch's key, not just one key.

use super::{forest, general_log::GeneralParameters};
use crate::{Error, Result, ensure, hash, hash::Hash};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub size: u64,
    pub root: Hash,
    pub context: Hash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpochState {
    /// Fold of the completed epochs strictly before the active epoch.
    pub closed: Hash,
    pub active: Hash,
}

#[derive(Clone, Debug)]
pub struct InclusionProof {
    pub state: EpochState,
    /// Fold strictly before the epoch containing the requested position.
    pub prefix: Hash,
    /// Full inner roots from that epoch through the last closed epoch.
    pub closed_roots: Vec<Hash>,
    pub inner: forest::InclusionProof,
}

impl InclusionProof {
    pub fn logical_bytes(&self) -> usize {
        96 + 32 * self.closed_roots.len() + self.inner.logical_bytes()
    }
}

#[derive(Clone, Debug, Default)]
pub enum ConsistencyProof {
    #[default]
    Trivial,
    Extension {
        old: EpochState,
        new: EpochState,
        /// Empty within one epoch; otherwise starts with the old active epoch.
        closed_roots: Vec<Hash>,
        inner: Box<forest::ConsistencyProof>,
    },
}

impl ConsistencyProof {
    pub fn logical_bytes(&self) -> usize {
        match self {
            Self::Trivial => 1,
            Self::Extension {
                closed_roots,
                inner,
                ..
            } => 129 + 32 * closed_roots.len() + inner.logical_bytes(),
        }
    }
}

/// Returns 2^(2^epoch), with the final supported epoch shortened to 2^63.
/// Epochs beyond index six cannot fit in the u64 calendar and are rejected.
pub fn epoch_capacity(epoch: usize) -> Result<u64> {
    ensure(epoch <= 6, "epoch capacity overflow")?;
    let index = u32::try_from(epoch).map_err(|_| Error("epoch index overflow"))?;
    let exponent = 1_u32
        .checked_shl(index)
        .ok_or(Error("epoch exponent overflow"))?;
    1_u64
        .checked_shl(exponent.min(63))
        .ok_or(Error("epoch capacity overflow"))
}

#[derive(Clone)]
struct EpochKey {
    start: u64,
    capacity: u64,
    empty: forest::Checkpoint,
    verifier: forest::ForestVerifier,
}

impl EpochKey {
    fn checkpoint(&self, size: u64, root: Hash) -> forest::Checkpoint {
        forest::Checkpoint {
            size,
            root,
            context: self.empty.context,
        }
    }
}

/// An append-only registry of caller-provisioned verification keys.
///
/// Registering a future key preserves all existing checkpoints. The log ID
/// identifies the instance; it does not authenticate a supplied SRS. Keys must
/// come from the caller's trusted setup/parameter validation process.
#[derive(Clone)]
pub struct EpochVerifier {
    context: Hash,
    keys: Vec<EpochKey>,
    capacity: u64,
}

impl EpochVerifier {
    pub fn new(log_id: Hash, first: &GeneralParameters) -> Result<Self> {
        let mut verifier = Self {
            context: hash::tagged(b"epoch-forest/context/v1", &[&log_id]),
            keys: Vec::new(),
            capacity: 0,
        };
        verifier.register_epoch(first)?;
        Ok(verifier)
    }

    pub fn register_epoch(&mut self, parameters: &GeneralParameters) -> Result<()> {
        let capacity = epoch_capacity(self.keys.len())?;
        ensure(
            parameters.capacity() == capacity,
            "wrong epoch parameter capacity",
        )?;
        let total = self
            .capacity
            .checked_add(capacity)
            .ok_or(Error("total epoch capacity overflow"))?;
        let key = EpochKey {
            start: self.capacity,
            capacity,
            empty: forest::ForestLog::new_deferred(parameters).checkpoint(),
            verifier: forest::ForestVerifier::new(parameters),
        };
        self.keys.push(key);
        self.capacity = total;
        Ok(())
    }

    pub fn registered_epochs(&self) -> usize {
        self.keys.len()
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    fn empty_fold(&self) -> Hash {
        hash::tagged(b"epoch-forest/empty/v1", &[&self.context])
    }

    // A full epoch stays active until the first record in the next epoch.
    fn locate(&self, size: u64) -> Result<(usize, u64)> {
        ensure(
            size <= self.capacity,
            "epoch parameters not provisioned for size",
        )?;
        let index = self
            .keys
            .iter()
            .position(|key| size <= key.start + key.capacity)
            .ok_or(Error("missing epoch parameters"))?;
        Ok((index, size - self.keys[index].start))
    }

    fn fold(&self, prefix: Hash, epoch: usize, root: Hash) -> Hash {
        let key = &self.keys[epoch];
        hash::tagged(
            b"epoch-forest/seal/v1",
            &[
                &self.context,
                &(epoch as u64).to_be_bytes(),
                &key.start.to_be_bytes(),
                &key.capacity.to_be_bytes(),
                &key.empty.context,
                &prefix,
                &root,
            ],
        )
    }

    fn checkpoint(&self, size: u64, epoch: usize, state: EpochState) -> Checkpoint {
        Checkpoint {
            size,
            context: self.context,
            root: hash::tagged(
                b"epoch-forest/checkpoint/v1",
                &[
                    &self.context,
                    &size.to_be_bytes(),
                    &(epoch as u64).to_be_bytes(),
                    &self.keys[epoch].empty.context,
                    &state.closed,
                    &state.active,
                ],
            ),
        }
    }

    fn validate(&self, checkpoint: &Checkpoint) -> Result<(usize, u64)> {
        ensure(
            checkpoint.context == self.context,
            "wrong epoch log context",
        )?;
        let location = self.locate(checkpoint.size)?;
        if checkpoint.size == 0 {
            let empty = self.checkpoint(
                0,
                0,
                EpochState {
                    closed: self.empty_fold(),
                    active: self.keys[0].empty.root,
                },
            );
            ensure(*checkpoint == empty, "invalid empty epoch checkpoint")?;
        }
        Ok(location)
    }

    fn inspect_state(&self, cp: &Checkpoint, epoch: usize, state: EpochState) -> Result<()> {
        if epoch == 0 {
            ensure(
                state.closed == self.empty_fold(),
                "nonempty initial epoch fold",
            )?;
        }
        ensure(
            *cp == self.checkpoint(cp.size, epoch, state),
            "epoch checkpoint mismatch",
        )
    }

    pub fn verify_inclusion(
        &self,
        cp: &Checkpoint,
        index: u64,
        record: &[u8],
        proof: &InclusionProof,
    ) -> Result<()> {
        let (active, active_size) = self.validate(cp)?;
        ensure(index < cp.size, "epoch record index out of range")?;
        let (selected, count) = self.locate(index + 1)?;
        ensure(
            proof.closed_roots.len() == active - selected,
            "wrong closed epoch path length",
        )?;
        self.inspect_state(cp, active, proof.state)?;
        if selected == 0 {
            ensure(
                proof.prefix == self.empty_fold(),
                "wrong initial epoch path prefix",
            )?;
        }
        let mut folded = proof.prefix;
        for (offset, root) in proof.closed_roots.iter().enumerate() {
            folded = self.fold(folded, selected + offset, *root);
        }
        ensure(
            folded == proof.state.closed,
            "closed epoch inclusion mismatch",
        )?;
        let (size, root) = if selected == active {
            (active_size, proof.state.active)
        } else {
            (self.keys[selected].capacity, proof.closed_roots[0])
        };
        let key = &self.keys[selected];
        key.verifier.verify_inclusion(
            &key.checkpoint(size, root),
            count - 1,
            &encode_record(index, record)?,
            &proof.inner,
        )
    }

    pub fn verify_consistency(
        &self,
        old: &Checkpoint,
        new: &Checkpoint,
        proof: &ConsistencyProof,
    ) -> Result<()> {
        let (old_epoch, old_size) = self.validate(old)?;
        let (new_epoch, new_size) = self.validate(new)?;
        ensure(old.size <= new.size, "reversed epoch checkpoints")?;
        if old.size == 0 || old.size == new.size {
            ensure(
                matches!(proof, ConsistencyProof::Trivial),
                "noncanonical trivial epoch proof",
            )?;
            return ensure(
                old.size == 0 || old == new,
                "unequal same-size epoch checkpoints",
            );
        }
        let ConsistencyProof::Extension {
            old: a,
            new: b,
            closed_roots,
            inner,
        } = proof
        else {
            return Err(Error("missing epoch extension proof"));
        };
        ensure(
            closed_roots.len() == new_epoch - old_epoch,
            "wrong epoch extension path length",
        )?;
        self.inspect_state(old, old_epoch, *a)?;
        self.inspect_state(new, new_epoch, *b)?;
        let mut folded = a.closed;
        for (offset, root) in closed_roots.iter().enumerate() {
            folded = self.fold(folded, old_epoch + offset, *root);
        }
        ensure(folded == b.closed, "closed epoch extension mismatch")?;
        let key = &self.keys[old_epoch];
        let target = if old_epoch == new_epoch {
            key.checkpoint(new_size, b.active)
        } else {
            key.checkpoint(key.capacity, closed_roots[0])
        };
        key.verifier
            .verify_consistency(&key.checkpoint(old_size, a.active), &target, inner)
    }
}

fn encode_record(index: u64, record: &[u8]) -> Result<Vec<u8>> {
    let capacity = record
        .len()
        .checked_add(8)
        .ok_or(Error("epoch record length overflow"))?;
    let mut encoded = Vec::with_capacity(capacity);
    encoded.extend_from_slice(&index.to_be_bytes());
    encoded.extend_from_slice(record);
    Ok(encoded)
}

pub struct EpochLog<'a> {
    parameters: Vec<&'a GeneralParameters>,
    verifier: EpochVerifier,
    epochs: Vec<forest::ForestLog<'a>>,
    closed_roots: Vec<Hash>,
    folds: Vec<Hash>,
    current: Checkpoint,
}

impl<'a> EpochLog<'a> {
    pub fn new(log_id: Hash, first: &'a GeneralParameters) -> Result<Self> {
        let verifier = EpochVerifier::new(log_id, first)?;
        let initial = forest::ForestLog::new_deferred(first);
        let empty = verifier.empty_fold();
        let current = verifier.checkpoint(
            0,
            0,
            EpochState {
                closed: empty,
                active: initial.checkpoint().root,
            },
        );
        Ok(Self {
            parameters: vec![first],
            verifier,
            epochs: vec![initial],
            closed_roots: Vec::new(),
            folds: vec![empty],
            current,
        })
    }

    /// Provision the next epoch without changing any checkpoint or old state.
    /// Parameter generation and validation are outside append's work bound.
    pub fn register_epoch(&mut self, parameters: &'a GeneralParameters) -> Result<()> {
        self.verifier.register_epoch(parameters)?;
        self.parameters.push(parameters);
        Ok(())
    }

    pub fn verifier_key(&self) -> EpochVerifier {
        self.verifier.clone()
    }
    pub fn len(&self) -> u64 {
        self.current.size
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn checkpoint(&self) -> Checkpoint {
        self.current
    }
    pub fn active_epochs(&self) -> usize {
        self.epochs.len()
    }
    pub fn capacity(&self) -> u64 {
        self.verifier.capacity()
    }

    pub fn append(&mut self, record: &[u8]) -> Result<u64> {
        ensure(
            self.len() < self.capacity(),
            "next epoch parameters not provisioned",
        )?;
        let index = self.len();
        let encoded = encode_record(index, record)?;
        let active = self.epochs.len() - 1;
        if self.epochs[active].len() == self.parameters[active].capacity() {
            // Prepare the successful append before changing the outer chain.
            let mut next = forest::ForestLog::new_deferred(self.parameters[active + 1]);
            next.append(&encoded)?;
            let root = self.epochs[active].checkpoint().root;
            let folded = self.verifier.fold(self.folds[active], active, root);
            self.closed_roots.push(root);
            self.folds.push(folded);
            self.epochs.push(next);
        } else {
            self.epochs[active].append(&encoded)?;
        }
        let active = self.epochs.len() - 1;
        let state = EpochState {
            closed: self.folds[active],
            active: self.epochs[active].checkpoint().root,
        };
        self.current = self.verifier.checkpoint(index + 1, active, state);
        Ok(index)
    }

    fn state_at(&self, size: u64) -> Result<(usize, u64, EpochState)> {
        ensure(size <= self.len(), "epoch endpoint exceeds stored log")?;
        let (epoch, local) = self.verifier.locate(size)?;
        Ok((
            epoch,
            local,
            EpochState {
                closed: self.folds[epoch],
                active: self.epochs[epoch].checkpoint_at(local)?.root,
            },
        ))
    }

    pub fn checkpoint_at(&self, size: u64) -> Result<Checkpoint> {
        let (epoch, _, state) = self.state_at(size)?;
        Ok(self.verifier.checkpoint(size, epoch, state))
    }

    pub fn prove_inclusion(&self, index: u64, size: u64) -> Result<InclusionProof> {
        let (active, local, state) = self.state_at(size)?;
        ensure(index < size, "epoch record index out of range")?;
        let (selected, count) = self.verifier.locate(index + 1)?;
        let endpoint = if selected == active {
            local
        } else {
            self.parameters[selected].capacity()
        };
        Ok(InclusionProof {
            state,
            prefix: self.folds[selected],
            closed_roots: self.closed_roots[selected..active].to_vec(),
            inner: self.epochs[selected].prove_inclusion(count - 1, endpoint)?,
        })
    }

    pub fn prove_consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        ensure(
            old <= new && new <= self.len(),
            "invalid epoch consistency endpoints",
        )?;
        if old == 0 || old == new {
            return Ok(ConsistencyProof::Trivial);
        }
        let (old_epoch, old_size, a) = self.state_at(old)?;
        let (new_epoch, new_size, b) = self.state_at(new)?;
        let endpoint = if old_epoch == new_epoch {
            new_size
        } else {
            self.parameters[old_epoch].capacity()
        };
        Ok(ConsistencyProof::Extension {
            old: a,
            new: b,
            closed_roots: self.closed_roots[old_epoch..new_epoch].to_vec(),
            inner: Box::new(self.epochs[old_epoch].prove_consistency(old_size, endpoint)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::algebraic::{forest_schedule::ForestSchedule, setup::PublicPowers};
    use rand::{SeedableRng, rngs::StdRng};

    fn parameters(compact: bool) -> Vec<GeneralParameters> {
        let mut rng = StdRng::seed_from_u64(3500);
        let primary = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        let authentication = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        (0..4)
            .map(|epoch| {
                let plan = ForestSchedule::for_capacity(epoch_capacity(epoch).unwrap()).unwrap();
                let mut parameters = if compact {
                    GeneralParameters::from_shared_powers_compact(
                        plan.widths(),
                        &primary,
                        &authentication,
                    )
                } else {
                    GeneralParameters::from_shared_powers(plan.widths(), &primary, &authentication)
                }
                .unwrap();
                if !compact {
                    parameters.precompute_opening_updates();
                }
                parameters
            })
            .collect()
    }

    fn provisioned<'a>(parameters: &'a [GeneralParameters], records: &[Vec<u8>]) -> EpochLog<'a> {
        let mut log = EpochLog::new([7; 32], &parameters[0]).unwrap();
        for p in &parameters[1..] {
            log.register_epoch(p).unwrap();
        }
        for record in records {
            log.append(record).unwrap();
        }
        log
    }

    #[test]
    fn historical_queries_survive_epoch_transitions_and_detach() {
        let records: Vec<_> = (0_u64..23)
            .map(|i| match i % 3 {
                0 => Vec::new(),
                1 => vec![0, 255, 0],
                _ => i.to_be_bytes().to_vec(),
            })
            .collect();
        let mut reference = None;
        for compact in [false, true] {
            let parameters = parameters(compact);
            let mut log = EpochLog::new([7; 32], &parameters[0]).unwrap();
            let mut upfront = provisioned(&parameters, &[]);
            let mut checkpoints = vec![log.checkpoint()];
            for (index, record) in records.iter().enumerate() {
                if log.len() == log.capacity() {
                    let before = log.checkpoint();
                    let count = log.active_epochs();
                    assert!(log.append(record).is_err());
                    assert_eq!(log.checkpoint(), before);
                    assert_eq!(log.active_epochs(), count);
                    log.register_epoch(&parameters[count]).unwrap();
                    assert_eq!(log.checkpoint(), before);
                    assert_eq!(log.active_epochs(), count);
                }
                assert_eq!(log.append(record).unwrap(), index as u64);
                upfront.append(record).unwrap();
                assert_eq!(log.checkpoint(), upfront.checkpoint());
                checkpoints.push(log.checkpoint());
            }
            assert_eq!(log.active_epochs(), 4);
            if let Some(expected) = &reference {
                assert_eq!(&checkpoints, expected);
            } else {
                reference = Some(checkpoints.clone());
            }
            let before: Vec<_> = log.epochs.iter().map(|e| e.witness_maintenance()).collect();
            assert!(before.iter().any(|m| m.pending_columns > 0));
            let mut inclusions = Vec::new();
            let mut consistencies = Vec::new();
            for n in 0..=23 {
                assert_eq!(log.checkpoint_at(n).unwrap(), checkpoints[n as usize]);
                for i in 0..n {
                    inclusions.push((i, n, log.prove_inclusion(i, n).unwrap()));
                }
                for m in 0..=n {
                    consistencies.push((m, n, log.prove_consistency(m, n).unwrap()));
                }
            }
            assert_eq!(inclusions.len(), 276);
            assert_eq!(consistencies.len(), 300);
            assert_eq!(
                before,
                log.epochs
                    .iter()
                    .map(|e| e.witness_maintenance())
                    .collect::<Vec<_>>()
            );
            assert!(log.checkpoint_at(24).is_err());
            assert!(log.prove_inclusion(23, 23).is_err());
            assert!(log.prove_consistency(23, 22).is_err());
            let verifier = log.verifier_key();
            drop(log);
            drop(upfront);
            drop(parameters);
            for (i, n, proof) in inclusions {
                verifier
                    .verify_inclusion(&checkpoints[n as usize], i, &records[i as usize], &proof)
                    .unwrap();
            }
            for (m, n, proof) in consistencies {
                verifier
                    .verify_consistency(&checkpoints[m as usize], &checkpoints[n as usize], &proof)
                    .unwrap();
            }
        }
    }

    #[test]
    fn parameter_registration_preserves_old_keys_and_is_checked() {
        let parameters = parameters(false);
        assert!(EpochLog::new([7; 32], &parameters[1]).is_err());
        let mut log = EpochLog::new([7; 32], &parameters[0]).unwrap();
        let mut verifier = log.verifier_key();
        log.append(b"first").unwrap();
        let old = log.checkpoint();
        let old_proof = log.prove_inclusion(0, 1).unwrap();
        assert!(log.register_epoch(&parameters[2]).is_err());
        assert_eq!(log.capacity(), 2);
        assert_eq!(log.verifier_key().registered_epochs(), 1);
        log.register_epoch(&parameters[1]).unwrap();
        log.append(b"second").unwrap();
        log.append(b"third").unwrap();
        let new = log.checkpoint();
        let proof = log.prove_consistency(1, 3).unwrap();
        assert!(verifier.verify_consistency(&old, &new, &proof).is_err());
        assert!(verifier.register_epoch(&parameters[0]).is_err());
        verifier.register_epoch(&parameters[1]).unwrap();
        verifier
            .verify_inclusion(&old, 0, b"first", &old_proof)
            .unwrap();
        verifier.verify_consistency(&old, &new, &proof).unwrap();
        assert_eq!(log.checkpoint_at(1).unwrap(), old);
    }

    #[test]
    fn altered_paths_and_conflicting_inner_histories_are_rejected() {
        let parameters = parameters(false);
        let records: Vec<_> = (0_u64..23).map(|i| i.to_be_bytes().to_vec()).collect();
        let log = provisioned(&parameters, &records);
        let verifier = log.verifier_key();
        let cp = log.checkpoint();
        let original = log.prove_inclusion(0, 23).unwrap();
        verifier
            .verify_inclusion(&cp, 0, &records[0], &original)
            .unwrap();
        let mut changed = original.clone();
        changed.closed_roots[0][0] ^= 1;
        assert!(
            verifier
                .verify_inclusion(&cp, 0, &records[0], &changed)
                .is_err()
        );
        changed = original.clone();
        changed.closed_roots.pop();
        assert!(
            verifier
                .verify_inclusion(&cp, 0, &records[0], &changed)
                .is_err()
        );
        changed = original.clone();
        changed.closed_roots.push([0; 32]);
        assert!(
            verifier
                .verify_inclusion(&cp, 0, &records[0], &changed)
                .is_err()
        );
        changed = original.clone();
        changed.prefix[0] ^= 1;
        assert!(
            verifier
                .verify_inclusion(&cp, 0, &records[0], &changed)
                .is_err()
        );
        changed = original.clone();
        // Openings at two points of a linear polynomial may share a witness.
        // Substitute a proof from a different committed epoch instead.
        changed.inner = log.prove_inclusion(2, 23).unwrap().inner;
        assert!(
            verifier
                .verify_inclusion(&cp, 0, &records[0], &changed)
                .is_err()
        );
        assert!(
            verifier
                .verify_inclusion(&cp, 0, b"changed", &original)
                .is_err()
        );
        let wrong_id = EpochVerifier::new([8; 32], &parameters[0]).unwrap();
        assert!(
            wrong_id
                .verify_inclusion(
                    &log.checkpoint_at(1).unwrap(),
                    0,
                    &records[0],
                    &log.prove_inclusion(0, 1).unwrap()
                )
                .is_err()
        );

        let mut other_records = records.clone();
        other_records[0] = b"different first record".to_vec();
        let other = provisioned(&parameters, &other_records);
        let old = other.checkpoint_at(1).unwrap();
        let mut mixed = log.prove_consistency(1, 23).unwrap();
        if let ConsistencyProof::Extension { old: state, .. } = &mut mixed {
            // Both outer checkpoint states and the closing chain are valid.
            // Only the inner prefix relation distinguishes the conflicting log.
            *state = other.state_at(1).unwrap().2;
        }
        assert!(verifier.verify_consistency(&old, &cp, &mixed).is_err());
        let normal_old = log.checkpoint_at(1).unwrap();
        let mut malformed = log.prove_consistency(1, 23).unwrap();
        if let ConsistencyProof::Extension { closed_roots, .. } = &mut malformed {
            closed_roots.pop();
        }
        assert!(
            verifier
                .verify_consistency(&normal_old, &cp, &malformed)
                .is_err()
        );
        assert!(
            verifier
                .verify_consistency(&cp, &normal_old, &ConsistencyProof::Trivial)
                .is_err()
        );
        assert!(
            verifier
                .verify_consistency(&normal_old, &cp, &ConsistencyProof::Trivial)
                .is_err()
        );
        let mut different = cp;
        different.root[0] ^= 1;
        assert!(
            verifier
                .verify_consistency(&cp, &different, &ConsistencyProof::Trivial)
                .is_err()
        );
        let mut empty = log.checkpoint_at(0).unwrap();
        empty.root[0] ^= 1;
        assert!(
            verifier
                .verify_consistency(&empty, &cp, &ConsistencyProof::Trivial)
                .is_err()
        );
    }

    #[test]
    fn calendar_stays_polynomial_in_the_existing_log_and_checks_overflow() {
        let expected = [2, 4, 16, 256, 65_536, 4_294_967_296, 1_u64 << 63];
        let mut start = 0_u64;
        for (epoch, capacity) in expected.into_iter().enumerate() {
            assert_eq!(epoch_capacity(epoch).unwrap(), capacity);
            if epoch > 0 {
                assert!(u128::from(capacity) <= u128::from(start + 1).pow(2));
            }
            let plan = ForestSchedule::for_capacity(capacity).unwrap();
            assert_eq!(plan.capacity(), capacity);
            start += capacity;
        }
        assert!(epoch_capacity(7).is_err());
        assert!(epoch_capacity(usize::MAX).is_err());
    }
}
