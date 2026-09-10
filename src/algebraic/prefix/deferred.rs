//! Completed-only witness rows with at most one pending linear update.
use super::*;

#[derive(Clone, Copy)]
struct Pending {
    value: Fr,
    cursor: usize,
}

/// The current column supports every unfinished query. The next column is
/// generated one entry per witness service, before the next child arrives.
struct PreparedColumns {
    current: Vec<G1Affine>,
    next: Vec<G1Affine>,
    generated_entries: usize,
}

pub(in crate::algebraic) struct DeferredNode<'a> {
    parameters: &'a PrefixParameters,
    commitments: Vec<G1Affine>,
    openings: Vec<Vec<G1Affine>>,
    suffix_quotients: Vec<Vec<G1Affine>>,
    working: Vec<G1Affine>,
    pending: Option<Pending>,
    prefix_columns: Option<PreparedColumns>,
}

impl<'a> DeferredNode<'a> {
    pub(in crate::algebraic) fn new(parameters: &'a PrefixParameters) -> Self {
        Self {
            parameters,
            commitments: vec![G1Affine::zero()],
            openings: vec![Vec::new()],
            suffix_quotients: vec![vec![G1Affine::zero()]],
            working: Vec::new(),
            pending: None,
            prefix_columns: parameters
                .uses_compact_prefix_updates()
                .then(|| PreparedColumns {
                    current: vec![parameters.basis(0)],
                    next: Vec::new(),
                    generated_entries: 0,
                }),
        }
    }

    pub(in crate::algebraic) fn len(&self) -> usize {
        self.commitments.len() - 1
    }

    pub(in crate::algebraic) fn pending_columns(&self) -> usize {
        self.pending
            .map_or(0, |p| self.parameters.capacity() - p.cursor)
    }

    pub(in crate::algebraic) fn ready_for_next_child(&self) -> bool {
        self.pending.is_none()
            && self.prefix_columns.as_ref().is_none_or(|c| {
                c.next.is_empty()
                    && c.current.len()
                        == if self.len() == self.parameters.capacity() {
                            0
                        } else {
                            self.len() + 1
                        }
            })
    }

    pub(in crate::algebraic) fn prefix_entries_generated(&self) -> usize {
        self.prefix_columns
            .as_ref()
            .map_or(0, |c| c.generated_entries)
    }

    pub(in crate::algebraic) fn retained_group_elements(&self) -> usize {
        self.commitments.len()
            + self.openings.iter().map(Vec::len).sum::<usize>()
            + self.suffix_quotients.iter().map(Vec::len).sum::<usize>()
            + self.working.len()
            + self.prefix_workspace_points()
    }

    pub(in crate::algebraic) fn prefix_workspace_points(&self) -> usize {
        self.prefix_columns
            .as_ref()
            .map_or(0, |c| c.current.len() + c.next.len())
    }

    pub(in crate::algebraic) fn freeze(&mut self, value: Fr) -> Result<()> {
        ensure(self.pending.is_none(), "witness service deadline missed")?;
        let j = self.len();
        ensure(j < self.parameters.capacity(), "node is full")?;
        ensure(
            self.prefix_columns
                .as_ref()
                .is_none_or(|c| c.current.len() == j + 1 && c.next.is_empty()),
            "prefix column deadline missed",
        )?;
        let commitment =
            (self.commitments[j].into_group() + self.parameters.basis(j) * value).into_affine();
        self.commitments.push(commitment);
        self.openings.push(Vec::with_capacity(j + 1));
        // Q_0,n equals the new commitment; Q_n,n is the identity. Retain both
        // eventually so completed rows have the eager node's exact layout.
        let mut suffix = Vec::with_capacity(j + 2);
        suffix.push(commitment);
        self.suffix_quotients.push(suffix);
        self.pending = Some(Pending { value, cursor: 0 });
        if let Some(columns) = &mut self.prefix_columns {
            if j + 1 < self.parameters.capacity() {
                columns.next.push(self.parameters.basis(j + 1));
            }
        }
        Ok(())
    }

    /// Performs at most `limit` column services, each with bounded arithmetic.
    /// This does not assert worst-case bounds for Vec resizing or allocation.
    pub(in crate::algebraic) fn service(&mut self, limit: usize) -> usize {
        let mut serviced = 0;
        while serviced < limit {
            let Some(Pending { value, cursor: i }) = self.pending else {
                break;
            };
            let n = self.len();
            let old = if n == 1 {
                G1Affine::zero()
            } else {
                self.working[i]
            };
            let updated =
                (old.into_group() + self.parameters.opening_update(i, n - 1) * value).into_affine();
            if n == 1 {
                debug_assert_eq!(self.working.len(), i);
                self.working.push(updated);
            } else {
                self.working[i] = updated;
            }
            if i < n {
                self.openings[n].push(updated);
            }
            if 0 < i && i < n {
                let old = self.suffix_quotients[n - 1][i];
                let update = self
                    .prefix_columns
                    .as_ref()
                    .map_or_else(|| self.parameters.prefix_update(i, n - 1), |c| c.current[i]);
                let updated = (old.into_group() + update * value).into_affine();
                self.suffix_quotients[n].push(updated);
            }
            if let Some(columns) = &mut self.prefix_columns {
                if n < self.parameters.capacity() && columns.next.len() <= n {
                    let m = columns.next.len() - 1;
                    let next = self.parameters.next_prefix_point(n, m, columns.next[m]);
                    columns.next.push(next);
                    columns.generated_entries += 1;
                }
            }
            if i + 1 == n {
                self.suffix_quotients[n].push(G1Affine::zero());
            }
            if i + 1 == self.parameters.capacity() {
                self.pending = None;
                if let Some(columns) = &mut self.prefix_columns {
                    columns.current = std::mem::take(&mut columns.next);
                }
                debug_assert_eq!(self.openings[n].len(), n);
                debug_assert_eq!(self.suffix_quotients[n].len(), n + 1);
                if n == self.parameters.capacity() {
                    self.working = Vec::new();
                }
            } else {
                self.pending.as_mut().expect("pending column").cursor += 1;
            }
            serviced += 1;
        }
        serviced
    }

    fn validate(&self, boundary: Boundary) -> Result<()> {
        ensure(boundary.completed <= self.len(), "unavailable node history")?;
        ensure(
            boundary.active.is_none(),
            "completed-only node cannot have an active child",
        )
    }

    pub(in crate::algebraic) fn commitment(&self, boundary: Boundary) -> Result<Commitment> {
        self.validate(boundary)?;
        Ok(self.commitments[boundary.completed])
    }

    pub(in crate::algebraic) fn open(
        &self,
        boundary: Boundary,
        index: usize,
    ) -> Result<OpeningProof> {
        self.validate(boundary)?;
        let n = boundary.completed;
        ensure(index < n, "unoccupied completed-only opening")?;
        if let Some(witness) = self.openings[n].get(index) {
            return Ok(OpeningProof { witness: *witness });
        }
        let pending = self.pending.expect("unmaterialized latest row");
        debug_assert_eq!(n, self.len());
        debug_assert!(index >= pending.cursor);
        let old = if n == 1 {
            G1Affine::zero()
        } else {
            self.working[index]
        };
        Ok(OpeningProof {
            witness: (old.into_group()
                + self.parameters.opening_update(index, n - 1) * pending.value)
                .into_affine(),
        })
    }

    fn suffix(&self, boundary: Boundary, preserved: usize) -> Result<G1Projective> {
        self.validate(boundary)?;
        let n = boundary.completed;
        ensure(preserved <= n, "prefix includes unoccupied child")?;
        if preserved == n {
            return Ok(G1Projective::zero());
        }
        if let Some(point) = self.suffix_quotients[n].get(preserved) {
            return Ok(point.into_group());
        }
        let pending = self.pending.expect("unmaterialized latest prefix row");
        debug_assert_eq!(n, self.len());
        debug_assert!(preserved >= pending.cursor);
        Ok(self.suffix_quotients[n - 1][preserved].into_group()
            + self.prefix_columns.as_ref().map_or_else(
                || self.parameters.prefix_update(preserved, n - 1),
                |c| c.current[preserved],
            ) * pending.value)
    }

    pub(in crate::algebraic) fn prove_prefix(
        &self,
        old: Boundary,
        new: Boundary,
        preserved: usize,
    ) -> Result<PrefixProof> {
        let difference = self.suffix(new, preserved)? - self.suffix(old, preserved)?;
        if preserved == 0 {
            return Ok(PrefixProof::Empty);
        }
        if preserved == self.parameters.capacity() {
            return Ok(PrefixProof::Equal);
        }
        Ok(PrefixProof::Proper(Box::new(PrefixQuotient {
            quotient: difference.into_affine(),
            divisor: self.parameters.divisors[preserved],
            authentication: self.parameters.divisor_proofs[preserved].clone(),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn every_service_phase_matches_eager_rows_and_history() {
        compare_service_phases(false);
    }

    #[test]
    fn compact_columns_preserve_every_service_phase_without_query_preparation() {
        compare_service_phases(true);
    }

    fn compare_service_phases(compact: bool) {
        let mut rng = StdRng::seed_from_u64(2600);
        let primary = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        let authentication = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        let (mut commitments, mut openings, mut suffixes) = (0, 0, 0);
        for cached in [false, true] {
            let mut p = PrefixParameters::from_public_powers(4, &primary, &authentication).unwrap();
            let mut q = if compact {
                PrefixParameters::from_public_powers_compact(4, &primary, &authentication).unwrap()
            } else {
                PrefixParameters::from_public_powers(4, &primary, &authentication).unwrap()
            };
            if cached {
                p.precompute_opening_updates();
                q.precompute_opening_updates();
            }
            for mask in 0..16 {
                let mut eager = FrozenNode::new_completed(&p);
                let mut deferred = DeferredNode::new(&q);
                for j in 0..4 {
                    assert!(deferred.ready_for_next_child());
                    let value = Fr::from((mask >> j & 1) as u64);
                    eager.freeze(value).unwrap();
                    deferred.freeze(value).unwrap();
                    let before = deferred.commitments.clone();
                    assert!(deferred.freeze(value).is_err());
                    assert_eq!(deferred.commitments, before);
                    for phase in 0..=4 {
                        for n in 0..=j + 1 {
                            let boundary = Boundary {
                                completed: n,
                                active: None,
                            };
                            assert_eq!(
                                deferred.commitment(boundary).unwrap(),
                                eager.commitment(boundary).unwrap()
                            );
                            commitments += 1;
                            for i in 0..n {
                                assert_eq!(
                                    deferred.open(boundary, i).unwrap().witness,
                                    eager.open(boundary, i).unwrap().witness
                                );
                                openings += 1;
                            }
                            for m in 0..=n {
                                assert_eq!(
                                    deferred.suffix(boundary, m).unwrap(),
                                    eager.suffix(boundary, m).unwrap()
                                );
                                suffixes += 1;
                            }
                        }
                        if phase < 4 {
                            let generated = deferred.prefix_entries_generated();
                            assert_eq!(deferred.service(1), 1);
                            assert!(deferred.prefix_entries_generated() - generated <= 1);
                            assert!(deferred.prefix_workspace_points() <= 8);
                        }
                    }
                    assert_eq!(deferred.openings, eager.openings);
                    assert_eq!(deferred.suffix_quotients, eager.suffix_quotients);
                    assert_eq!(
                        deferred.working.as_slice(),
                        eager.live_openings.as_deref().unwrap_or(&[])
                    );
                    assert_eq!(
                        deferred.retained_group_elements(),
                        eager.retained_group_elements() + deferred.prefix_workspace_points()
                    );
                }
                assert!(deferred.ready_for_next_child());
                assert_eq!(deferred.prefix_workspace_points(), 0);
                assert_eq!(
                    deferred.prefix_entries_generated(),
                    if compact { 6 } else { 0 }
                );
                assert!(deferred.freeze(Fr::zero()).is_err());
                assert_eq!(deferred.service(1), 0);
            }
        }
        assert_eq!((commitments, openings, suffixes), (2240, 3200, 5440));
    }

    #[test]
    fn missing_compact_column_rejects_before_node_mutation() {
        let mut rng = StdRng::seed_from_u64(3000);
        let primary = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        let authentication = PublicPowers::insecure_test_setup(4, &mut rng).unwrap();
        let p = PrefixParameters::from_public_powers_compact(4, &primary, &authentication).unwrap();
        let mut node = DeferredNode::new(&p);
        node.freeze(Fr::from(1u64)).unwrap();
        assert_eq!(node.service(4), 4);
        assert!(node.ready_for_next_child());
        node.prefix_columns.as_mut().unwrap().current.pop();
        assert!(!node.ready_for_next_child());
        let before = (node.commitments.clone(), node.retained_group_elements());
        assert!(node.freeze(Fr::from(2u64)).is_err());
        assert_eq!(
            before,
            (node.commitments.clone(), node.retained_group_elements())
        );
        assert_eq!(node.pending_columns(), 0);
    }
}
