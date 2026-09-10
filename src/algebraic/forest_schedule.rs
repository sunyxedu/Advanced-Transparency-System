//! Width planning for the experimental completed-child forest.
//!
//! The planner minimizes full prefix-table and ordinary-opening-cache points
//! within an explicit carry-work constraint. It changes parameter layout, not
//! the cryptographic construction or verification equations. Different layouts
//! have different parameter contexts and must be provisioned independently.

use crate::{Result, ensure};

/// A fixed-capacity, leaf-to-root layout for `ForestLog::new_deferred`.
///
/// If one child at a level covers T=2^e records, the width B=2^a satisfies
/// `a <= max(1, floor(e/2))`. Consequently `sum B/T < 9/2`: deferred witness
/// maintenance releases fewer than 4.5 columns per record in aggregate at every
/// stopping time. The current scheduler services at most height+1 columns on
/// any append. These are arithmetic bounds; allocations still affect latency.
///
/// Historical query work remains proportional to height. This planner supplies
/// neither key-query proofs nor automatic capacity expansion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForestSchedule {
    widths: Vec<usize>,
    capacity: u64,
    cached_table_points: usize,
    required_degree: usize,
}

impl ForestSchedule {
    /// Plan an exact power-of-two capacity in 2..=2^63.
    ///
    /// For capacity N=2^L, set q=max(1,ceil(log2 L)) and cap widths at
    /// 2^ceil(L/q), limited to this implementation's maximum width of 256.
    /// The capped increasing-width ramp sets the height budget; a balancing
    /// rule then minimizes cached table points within that budget.
    /// No capacity rounding is performed.
    ///
    /// Before the width-256 limit applies, the family has O(log log N) height
    /// and O(q N^(2/q)) cached table points. The fixed Rust limits do not define
    /// an unbounded asymptotic family. This choice optimizes a parameter count,
    /// not measured latency or the total retained log archive.
    ///
    /// ```
    /// use ats::algebraic::forest_schedule::ForestSchedule;
    /// let schedule = ForestSchedule::for_capacity(1 << 19)?;
    /// assert_eq!(schedule.capacity(), 1 << 19);
    /// assert!(schedule.height() <= 9);
    /// assert!(schedule.required_degree() <= 16);
    /// // Pass schedule.widths() to GeneralParameters::from_shared_powers.
    /// # Ok::<(), ats::Error>(())
    /// ```
    pub fn for_capacity(capacity: u64) -> Result<Self> {
        let exponent = capacity_exponent(capacity)?;
        let q = (u32::BITS - (exponent - 1).leading_zeros()).max(1);
        let cap_bits = exponent.div_ceil(q).min(8);
        let mut covered = 0;
        let mut height = 0;
        while covered < exponent {
            covered += allowed_bits(covered, exponent, cap_bits);
            height += 1;
        }
        Self::with_limits(capacity, height, 1 << cap_bits)
    }

    /// Minimize cached table points with at most `max_height` levels and widths
    /// no greater than `max_width`, subject to the carry-work constraint.
    ///
    /// The objective is exactly sum [B(B+1)/2 + B^2]: full prefix quotient
    /// tables plus the optional ordinary-opening cache. Other setup elements,
    /// records and historical witnesses are excluded. Ties prefer a smaller
    /// required power degree, then fewer levels. This is optimal within the
    /// stated layout family, not among all possible log constructions.
    ///
    /// `max_width` must be a power of two in 2..=256. Infeasible height limits
    /// and non-power-of-two capacities are rejected. Height budgets above
    /// log2(capacity) are harmless and never cause larger allocations.
    /// Planning takes O(min(max_height, log2(capacity))) time and space.
    pub fn with_limits(capacity: u64, max_height: usize, max_width: usize) -> Result<Self> {
        let exponent = capacity_exponent(capacity)?;
        ensure(max_height > 0, "empty forest height budget")?;
        ensure(
            (2..=256).contains(&max_width) && max_width.is_power_of_two(),
            "unsupported forest width limit",
        )?;
        let height = max_height.min(exponent as usize);
        let cap_bits = max_width.trailing_zeros();
        let mut covered = 0;
        let mut widths = Vec::with_capacity(height);
        let mut cost = 0;
        // Swapping an inverted adjacent pair preserves admissibility, so an
        // optimum can have nondecreasing exponents. Its next exponent cannot
        // exceed the remaining average. If it is below both that floor and the
        // allowed bound, move one bit from a later exponent at least two larger:
        // all intermediate bounds relax, and strict convexity reduces the cost.
        // This forces the rule below. Splitting a non-unit exponent also lowers
        // the table cost while preserving admissibility, so use the full budget.
        for remaining in (1..=height).rev() {
            let average = (exponent - covered) / remaining as u32;
            let bits = allowed_bits(covered, exponent, cap_bits).min(average);
            let width = 1 << bits;
            widths.push(width);
            cost += table_points(width);
            covered += bits;
        }
        ensure(covered == exponent, "infeasible forest height budget")?;
        let required_degree = *widths.iter().max().expect("nonempty schedule");
        Ok(Self {
            widths,
            capacity,
            cached_table_points: cost,
            required_degree,
        })
    }

    pub fn widths(&self) -> &[usize] {
        &self.widths
    }

    pub fn capacity(&self) -> u64 {
        self.capacity
    }

    pub fn height(&self) -> usize {
        self.widths.len()
    }

    /// Minimum degree required by both independently sourced public-power sets.
    /// A larger supplied SRS still exposes its actual degree and must be charged.
    pub fn required_degree(&self) -> usize {
        self.required_degree
    }

    /// Full prefix quotient points plus the optional ordinary-opening cache.
    /// Compact prefix tables or an omitted opening cache have different counts.
    pub fn cached_table_points(&self) -> usize {
        self.cached_table_points
    }
}

fn capacity_exponent(capacity: u64) -> Result<u32> {
    ensure(
        capacity >= 2 && capacity.is_power_of_two(),
        "forest capacity must be an exact power of two in 2..=2^63",
    )?;
    Ok(capacity.trailing_zeros())
}

fn allowed_bits(covered: u32, exponent: u32, cap_bits: u32) -> u32 {
    (covered / 2).max(1).min(cap_bits).min(exponent - covered)
}

fn table_points(width: usize) -> usize {
    width * (width + 1) / 2 + width * width
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_work_bound(schedule: &ForestSchedule) {
        let mut period = 1_u64;
        let mut stops = vec![0, 1, schedule.capacity()];
        for (level, &width) in schedule.widths().iter().enumerate() {
            assert!((2..=256).contains(&width) && width.is_power_of_two());
            assert!(width as u64 <= if level == 0 { 2 } else { period });
            assert!((width as u64).div_ceil(period) <= if level == 0 { 2 } else { 1 });
            stops.extend([period - 1, period, period + 1]);
            period = period.checked_mul(width as u64).unwrap();
        }
        assert_eq!(period, schedule.capacity());
        assert_eq!(
            schedule.required_degree(),
            *schedule.widths().iter().max().unwrap()
        );
        for n in stops.into_iter().filter(|&n| n <= schedule.capacity()) {
            let mut period = 1_u128;
            let mut released = 0;
            for &width in schedule.widths() {
                released += u128::from(n) / period * width as u128;
                period *= width as u128;
            }
            assert!(2 * released <= 9 * u128::from(n));
        }
        assert_eq!(
            schedule.cached_table_points(),
            schedule.widths().iter().map(|&b| table_points(b)).sum()
        );
    }

    #[test]
    fn default_schedules_preserve_capacity_and_work_through_u64_limit() {
        for exponent in 1..=63 {
            let plan = ForestSchedule::for_capacity(1_u64 << exponent).unwrap();
            assert_work_bound(&plan);
            let q = (u32::BITS - (exponent - 1_u32).leading_zeros()).max(1);
            let cap_bits = exponent.div_ceil(q).min(8);
            let mut covered = 0;
            let mut ramp_cost = 0;
            let mut ramp_height = 0;
            while covered < exponent {
                let bits = allowed_bits(covered, exponent, cap_bits);
                ramp_cost += table_points(1 << bits);
                ramp_height += 1;
                covered += bits;
            }
            assert!(plan.cached_table_points() <= ramp_cost);
            assert!(plan.height() <= ramp_height);
            assert!(plan.required_degree() <= 1 << cap_bits);
        }
    }

    #[test]
    fn invalid_limits_are_rejected_without_rounding_or_large_allocations() {
        for capacity in [0, 1, 3, 63, (1_u64 << 63) + 1, u64::MAX] {
            assert!(ForestSchedule::for_capacity(capacity).is_err());
            assert!(ForestSchedule::with_limits(capacity, usize::MAX, 256).is_err());
        }
        for width in [0, 1, 3, 257, 512, usize::MAX] {
            assert!(ForestSchedule::with_limits(64, 6, width).is_err());
        }
        assert!(ForestSchedule::with_limits(64, 0, 256).is_err());
        assert!(ForestSchedule::with_limits(64, 4, 256).is_err());
        assert!(ForestSchedule::with_limits(64, 5, 2).is_err());
        let binary = ForestSchedule::with_limits(1 << 63, usize::MAX, 2).unwrap();
        assert_eq!(binary.widths(), vec![2; 63]);
        assert_work_bound(&binary);
    }

    // Independent enumeration of all power-of-two compositions at small sizes.
    // This verifies optimality and infeasible budgets, not only one chosen path.
    fn enumerate(exponent: u32, covered: u32, widths: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if covered == exponent {
            out.push(widths.clone());
            return;
        }
        for bits in 1..=(exponent - covered).min(8) {
            let width = 1_usize << bits;
            let period = 1_u64 << covered;
            let admitted = if covered < 2 {
                width == 2
            } else {
                width as u64 * width as u64 <= period
            };
            if admitted {
                widths.push(width);
                enumerate(exponent, covered + bits, widths, out);
                widths.pop();
            }
        }
    }

    #[test]
    fn planner_matches_exhaustive_optima_under_both_limits() {
        for exponent in 1..=14 {
            let mut layouts = Vec::new();
            enumerate(exponent, 0, &mut Vec::new(), &mut layouts);
            for height in 1..=exponent as usize {
                for cap_bits in 1..=8 {
                    let expected = layouts
                        .iter()
                        .filter(|widths| widths.len() <= height)
                        .filter(|widths| widths.iter().all(|&b| b <= 1 << cap_bits))
                        .map(|widths| {
                            (
                                widths.iter().map(|&b| table_points(b)).sum::<usize>(),
                                *widths.iter().max().unwrap(),
                                widths.len(),
                            )
                        })
                        .min();
                    let actual = ForestSchedule::with_limits(1 << exponent, height, 1 << cap_bits);
                    match (expected, actual) {
                        (None, Err(_)) => {}
                        (Some(expected), Ok(plan)) => {
                            assert_eq!(
                                (
                                    plan.cached_table_points(),
                                    plan.required_degree(),
                                    plan.height()
                                ),
                                expected
                            );
                            assert_work_bound(&plan);
                        }
                        _ => panic!("planner disagrees with exhaustive feasibility"),
                    }
                }
            }
        }
    }

    #[test]
    fn planned_layouts_preserve_detached_historical_queries() {
        use crate::algebraic::{
            forest::{ForestLog, ForestVerifier},
            general_log::GeneralParameters,
            setup::PublicPowers,
        };
        use rand::{SeedableRng, rngs::StdRng};

        let default = ForestSchedule::for_capacity(64).unwrap();
        let binary = ForestSchedule::with_limits(64, 6, 2).unwrap();
        let mut rng = StdRng::seed_from_u64(3400);
        let primary =
            PublicPowers::insecure_test_setup(default.required_degree(), &mut rng).unwrap();
        let authentication =
            PublicPowers::insecure_test_setup(default.required_degree(), &mut rng).unwrap();
        let records: Vec<_> = (0_u64..64)
            .map(|i| match i % 3 {
                0 => Vec::new(),
                1 => vec![0, 255, 0],
                _ => i.to_be_bytes().to_vec(),
            })
            .collect();
        let endpoints = [0_u64, 1, 3, 15, 16, 17, 32, 63, 64];
        let mut default_checkpoints = None;
        for (plan, compact) in [(&default, false), (&binary, false), (&default, true)] {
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
            assert_eq!(parameters.capacity(), plan.capacity());
            assert_eq!(parameters.height(), plan.height());
            if !compact {
                parameters.precompute_opening_updates();
                let opening_points: usize = parameters
                    .levels
                    .iter()
                    .map(|p| p.opening_update_table_points())
                    .sum();
                assert_eq!(
                    parameters.quotient_table_points() + opening_points,
                    plan.cached_table_points()
                );
            }
            let verifier = ForestVerifier::new(&parameters);
            let mut log = ForestLog::new_deferred(&parameters);
            let mut checkpoints = vec![log.checkpoint()];
            for (index, record) in records.iter().enumerate() {
                assert_eq!(log.append(record).unwrap(), index as u64);
                checkpoints.push(log.checkpoint());
                assert!(log.witness_maintenance().columns_last_append <= plan.height() + 1);
            }
            assert!(log.witness_maintenance().pending_columns > 0);
            let before = log.witness_maintenance();
            let mut inclusions = Vec::new();
            let mut consistencies = Vec::new();
            for &n in &endpoints {
                assert_eq!(log.checkpoint_at(n).unwrap(), checkpoints[n as usize]);
                if n > 0 {
                    for i in [0, n / 2, n - 1] {
                        inclusions.push((n, i, log.prove_inclusion(i, n).unwrap()));
                    }
                }
                for &m in endpoints.iter().filter(|&&m| m <= n) {
                    consistencies.push((m, n, log.prove_consistency(m, n).unwrap()));
                }
            }
            assert_eq!(log.witness_maintenance(), before);
            assert!(log.append(b"capacity exceeded").is_err());
            assert_eq!(log.checkpoint(), checkpoints[64]);
            drop(log);
            drop(parameters);
            for (n, i, proof) in inclusions {
                verifier
                    .verify_inclusion(&checkpoints[n as usize], i, &records[i as usize], &proof)
                    .unwrap();
                verifier
                    .verify_inclusion_batched(
                        &checkpoints[n as usize],
                        i,
                        &records[i as usize],
                        &proof,
                        &mut rng,
                    )
                    .unwrap();
            }
            for (m, n, proof) in consistencies {
                verifier
                    .verify_consistency(&checkpoints[m as usize], &checkpoints[n as usize], &proof)
                    .unwrap();
            }
            if plan == &default {
                if let Some(original) = &default_checkpoints {
                    assert_eq!(&checkpoints, original);
                } else {
                    default_checkpoints = Some(checkpoints);
                }
            } else {
                assert_ne!(
                    checkpoints[64].context,
                    default_checkpoints.as_ref().unwrap()[64].context
                );
            }
        }
    }
}
