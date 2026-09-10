//! Experimental KZG nodes with retained historical openings and prefix proofs.
//!
//! The append-only hierarchy is analyzed in `docs/GENERAL_LOG_RESEARCH.md`.
//! This module provides its local algebra, not a completed or audited protocol.
//! Setup is quadratic in node width and is explicitly experimental.
use super::setup::PublicPowers;
use super::*;
use sha2::{Digest, Sha256};

mod deferred;
pub(super) use deferred::DeferredNode;

#[derive(Clone, Copy, Debug)]
pub struct Boundary {
    /// Number of permanently completed children.
    pub completed: usize,
    /// Current value of the next child, if it is still being constructed.
    pub active: Option<Fr>,
}

#[derive(Clone, Debug)]
pub enum PrefixProof {
    /// A zero-length prefix makes no equality assertion.
    Empty,
    /// Preserving the entire node requires equality of its commitments.
    Equal,
    Proper(Box<PrefixQuotient>),
}

#[derive(Clone, Debug)]
pub struct PrefixQuotient {
    pub quotient: G1Affine,
    pub divisor: G2Affine,
    pub authentication: OpeningProof,
}

impl PrefixProof {
    pub fn logical_bytes(&self) -> usize {
        match self {
            Self::Empty | Self::Equal => 1,
            Self::Proper(_) => 1 + 48 + 96 + 48,
        }
    }
}

#[derive(Clone, Debug)]
struct IntegerKey {
    capacity: usize,
    g1: G1Affine,
    g2: G2Affine,
    tau_g2: G2Affine,
}

impl IntegerKey {
    fn verify(
        &self,
        commitment: &Commitment,
        index: usize,
        value: Fr,
        proof: &OpeningProof,
    ) -> Result<()> {
        ensure(index < self.capacity, "node index exceeds capacity")?;
        ensure(
            valid_g1(commitment) && valid_g1(&proof.witness),
            "invalid node G1 point",
        )?;
        // Integer points require no exponentiation depending on the vector width.
        let point = Fr::from(index as u64);
        let left = commitment.into_group() - self.g1 * value;
        let right = self.tau_g2.into_group() - self.g2 * point;
        ensure(
            Bls12_381::multi_pairing(
                [
                    left.into_affine(),
                    (-proof.witness.into_group()).into_affine(),
                ],
                [self.g2, right.into_affine()],
            )
            .is_zero(),
            "node opening mismatch",
        )
    }
}

#[derive(Clone, Debug)]
pub struct PrefixVerifier {
    opening: IntegerKey,
    divisor_key: IntegerKey,
    divisor_commitment: Commitment,
    context: Hash,
}

impl PrefixVerifier {
    pub fn capacity(&self) -> usize {
        self.opening.capacity
    }

    pub fn context(&self) -> Hash {
        self.context
    }

    /// Field-element binding only. The outer protocol must bind byte encodings.
    pub fn verify_opening(
        &self,
        commitment: &Commitment,
        index: usize,
        value: Fr,
        proof: &OpeningProof,
    ) -> Result<()> {
        self.opening.verify(commitment, index, value, proof)
    }

    /// Proves equality at the first `preserved` domain positions.
    /// Both commitments, this verifier key, and the prefix length are caller-pinned.
    pub fn verify_prefix(
        &self,
        old: &Commitment,
        new: &Commitment,
        preserved: usize,
        proof: &PrefixProof,
    ) -> Result<()> {
        let Some(inner) = self.check_prefix_shape(old, new, preserved, proof)? else {
            return Ok(());
        };
        self.divisor_key.verify(
            &self.divisor_commitment,
            preserved,
            scalar(&encode_g2(&inner.divisor)),
            &inner.authentication,
        )?;
        let difference = new.into_group() - old.into_group();
        ensure(
            Bls12_381::multi_pairing(
                [
                    difference.into_affine(),
                    (-inner.quotient.into_group()).into_affine(),
                ],
                [self.opening.g2, inner.divisor],
            )
            .is_zero(),
            "preserved prefix differs",
        )
    }

    fn check_prefix_shape<'a>(
        &self,
        old: &Commitment,
        new: &Commitment,
        preserved: usize,
        proof: &'a PrefixProof,
    ) -> Result<Option<&'a PrefixQuotient>> {
        ensure(preserved <= self.capacity(), "prefix exceeds capacity")?;
        ensure(valid_g1(old) && valid_g1(new), "invalid endpoint G1 point")?;
        if preserved == 0 {
            ensure(
                matches!(proof, PrefixProof::Empty),
                "noncanonical empty prefix",
            )?;
            return Ok(None);
        }
        if preserved == self.capacity() {
            ensure(
                matches!(proof, PrefixProof::Equal),
                "noncanonical full prefix",
            )?;
            ensure(old == new, "full prefix differs")?;
            return Ok(None);
        }
        let PrefixProof::Proper(inner) = proof else {
            return Err(Error("missing prefix quotient"));
        };
        ensure(valid_g1(&inner.quotient), "invalid quotient G1 point")?;
        ensure(
            inner.divisor.is_on_curve() && inner.divisor.is_in_correct_subgroup_assuming_on_curve(),
            "invalid divisor G2 point",
        )?;
        Ok(Some(inner))
    }
}

#[derive(Clone, Copy)]
enum Equation {
    Opening {
        authentication: bool,
        commitment: Commitment,
        point: Fr,
        value: Fr,
        witness: G1Affine,
    },
    Prefix {
        difference: G1Affine,
        quotient: G1Affine,
        divisor: G2Affine,
    },
}

/// Internal queue: all statements and points are checked before verifier coins.
pub(super) struct EquationBatch {
    primary: IntegerKey,
    authentication: IntegerKey,
    equations: Vec<Equation>,
}

impl EquationBatch {
    pub(super) fn new(key: &PrefixVerifier) -> Self {
        Self {
            primary: key.opening.clone(),
            authentication: key.divisor_key.clone(),
            equations: Vec::new(),
        }
    }

    fn queue_opening(
        &mut self,
        key: &IntegerKey,
        authentication: bool,
        commitment: &Commitment,
        index: usize,
        value: Fr,
        proof: &OpeningProof,
    ) -> Result<()> {
        let expected = if authentication {
            &self.authentication
        } else {
            &self.primary
        };
        ensure(
            key.g1 == expected.g1 && key.g2 == expected.g2 && key.tau_g2 == expected.tau_g2,
            "batch requires shared primary and authentication keys",
        )?;
        ensure(index < key.capacity, "batch opening index exceeds capacity")?;
        ensure(
            valid_g1(commitment) && valid_g1(&proof.witness),
            "invalid batch opening point",
        )?;
        self.equations.push(Equation::Opening {
            authentication,
            commitment: *commitment,
            point: Fr::from(index as u64),
            value,
            witness: proof.witness,
        });
        Ok(())
    }

    pub(super) fn opening(
        &mut self,
        key: &PrefixVerifier,
        commitment: &Commitment,
        index: usize,
        value: Fr,
        proof: &OpeningProof,
    ) -> Result<()> {
        self.queue_opening(&key.opening, false, commitment, index, value, proof)
    }

    pub(super) fn prefix(
        &mut self,
        key: &PrefixVerifier,
        old: &Commitment,
        new: &Commitment,
        preserved: usize,
        proof: &PrefixProof,
    ) -> Result<()> {
        ensure(
            key.opening.g1 == self.primary.g1
                && key.opening.g2 == self.primary.g2
                && key.opening.tau_g2 == self.primary.tau_g2,
            "batch prefix requires a shared primary key",
        )?;
        let Some(inner) = key.check_prefix_shape(old, new, preserved, proof)? else {
            return Ok(());
        };
        self.queue_opening(
            &key.divisor_key,
            true,
            &key.divisor_commitment,
            preserved,
            scalar(&encode_g2(&inner.divisor)),
            &inner.authentication,
        )?;
        self.equations.push(Equation::Prefix {
            difference: (new.into_group() - old.into_group()).into_affine(),
            quotient: inner.quotient,
            divisor: inner.divisor,
        });
        Ok(())
    }

    pub(super) fn verify(self, rng: &mut (impl RngCore + CryptoRng)) -> Result<()> {
        if self.equations.is_empty() {
            return Ok(());
        }
        let mut left = G1Projective::zero();
        let mut witnesses = [G1Projective::zero(); 2];
        let mut used = [false; 2];
        let mut values = Fr::zero();
        let mut g1_terms = Vec::new();
        let mut g2_terms = Vec::new();
        // The complete immutable batch has been checked before drawing any coins.
        for equation in self.equations {
            let weight = Fr::rand(rng);
            match equation {
                Equation::Opening {
                    authentication,
                    commitment,
                    point,
                    value,
                    witness,
                } => {
                    left += commitment * weight + witness * (weight * point);
                    values += weight * value;
                    let slot = usize::from(authentication);
                    witnesses[slot] += witness * weight;
                    used[slot] = true;
                }
                Equation::Prefix {
                    difference,
                    quotient,
                    divisor,
                } => {
                    left += difference * weight;
                    g1_terms.push((-quotient.mul_bigint(weight.into_bigint())).into_affine());
                    g2_terms.push(divisor);
                }
            }
        }
        left -= self.primary.g1 * values;
        g1_terms.push(left.into_affine());
        g2_terms.push(self.primary.g2);
        for (slot, key) in [&self.primary, &self.authentication]
            .into_iter()
            .enumerate()
        {
            if used[slot] {
                g1_terms.push((-witnesses[slot]).into_affine());
                g2_terms.push(key.tau_g2);
            }
        }
        ensure(
            Bls12_381::multi_pairing(g1_terms, g2_terms).is_zero(),
            "randomized equation batch mismatch",
        )
    }
}

fn encode_g2(point: &G2Affine) -> Vec<u8> {
    let mut bytes = Vec::new();
    point
        .serialize_compressed(&mut bytes)
        .expect("Vec serialization");
    bytes
}

fn integer_points(capacity: usize) -> Vec<Fr> {
    (0..capacity).map(|i| Fr::from(i as u64)).collect()
}

fn derivatives(points: &[Fr]) -> Vec<Fr> {
    points
        .iter()
        .enumerate()
        .map(|(i, point)| {
            points
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, other)| *point - other)
                .product()
        })
        .collect()
}

#[cfg(test)]
fn lagrange_values(points: &[Fr], denominators: &[Fr], secret: Fr) -> Vec<Fr> {
    let product: Fr = points.iter().map(|point| secret - point).product();
    points
        .iter()
        .zip(denominators)
        .map(|(point, denominator)| product / ((secret - point) * denominator))
        .collect()
}

fn multiply_linear(coefficients: &[Fr], root: Fr) -> Vec<Fr> {
    let mut out = vec![Fr::zero(); coefficients.len() + 1];
    for (i, coefficient) in coefficients.iter().enumerate() {
        out[i] -= *coefficient * root;
        out[i + 1] += coefficient;
    }
    out
}

fn domain_polynomial(points: &[Fr]) -> Vec<Fr> {
    points
        .iter()
        .fold(vec![Fr::from(1u64)], |p, root| multiply_linear(&p, *root))
}

// Low-to-high coefficients; returns quotient and remainder even when not exact.
fn divide_linear(coefficients: &[Fr], root: Fr) -> (Vec<Fr>, Fr) {
    let degree = coefficients.len() - 1;
    let mut quotient = vec![Fr::zero(); degree];
    quotient[degree - 1] = coefficients[degree];
    for i in (1..degree).rev() {
        quotient[i - 1] = coefficients[i] + root * quotient[i];
    }
    let remainder = coefficients[0] + root * quotient[0];
    (quotient, remainder)
}

fn coefficient_basis(domain: &[Fr], root: Fr, denominator: Fr) -> Result<Vec<Fr>> {
    let (mut quotient, remainder) = divide_linear(domain, root);
    ensure(
        remainder.is_zero(),
        "domain polynomial division was not exact",
    )?;
    let inverse = denominator
        .inverse()
        .ok_or(Error("repeated domain point"))?;
    for coefficient in &mut quotient {
        *coefficient *= inverse;
    }
    Ok(quotient)
}

fn commit_g1(powers: &PublicPowers, coefficients: &[Fr]) -> G1Affine {
    G1Projective::msm_unchecked(&powers.g1_powers()[..coefficients.len()], coefficients)
        .into_affine()
}

fn commit_g2(powers: &PublicPowers, coefficients: &[Fr]) -> G2Affine {
    G2Projective::msm_unchecked(&powers.g2_powers()[..coefficients.len()], coefficients)
        .into_affine()
}

#[derive(Debug)]
pub struct PrefixParameters {
    verifier: PrefixVerifier,
    points: Vec<Fr>,
    derivatives: Vec<Fr>,
    diagonal: Vec<G1Affine>,
    /// Optional public U[i,j] table, indexed by changed position then opened position.
    opening_updates: Option<Vec<Vec<G1Affine>>>,
    /// Row m stores [L_j(tau)/Z_m(tau)]_1, for j >= m.
    quotients: Vec<Vec<G1Affine>>,
    /// Compact mode retains only row zero above and P[m,m] for 1<=m<B here.
    prefix_diagonal: Option<Vec<G1Affine>>,
    divisors: Vec<G2Affine>,
    divisor_proofs: Vec<OpeningProof>,
    #[cfg(test)]
    monomials: Vec<G1Affine>,
}

impl PrefixParameters {
    /// Local experiments only. Neither this nor the nested parameter setup is MPC.
    /// The authenticated divisor table keeps the detached verifier key constant-sized.
    pub fn insecure_test_setup(
        capacity: usize,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self> {
        ensure(
            (2..=256).contains(&capacity) && capacity.is_power_of_two(),
            "unsupported prefix laboratory capacity",
        )?;
        let primary = PublicPowers::insecure_test_setup(capacity, rng)?;
        let authentication = PublicPowers::insecure_test_setup(capacity, rng)?;
        Self::from_public_powers(capacity, &primary, &authentication)
    }

    /// Derive all tables using only validated public powers, without trapdoors.
    /// Callers must separately authenticate both SRS sources and establish their
    /// setup distribution. Algebraic validation cannot prove secret erasure.
    /// The current security argument assumes independent primary/authentication keys.
    pub fn from_public_powers(
        capacity: usize,
        primary: &PublicPowers,
        authentication: &PublicPowers,
    ) -> Result<Self> {
        Self::derive(capacity, primary, authentication, false)
    }

    /// Retain 2B-1 prefix-update points instead of B(B+1)/2.
    /// Eager appends reconstruct one column; deferred nodes prepare the next
    /// column during their existing service schedule. The original active-child
    /// hierarchy's arbitrary historical corrections may instead take O(B) work.
    pub fn from_public_powers_compact(
        capacity: usize,
        primary: &PublicPowers,
        authentication: &PublicPowers,
    ) -> Result<Self> {
        Self::derive(capacity, primary, authentication, true)
    }

    fn derive(
        capacity: usize,
        primary: &PublicPowers,
        authentication: &PublicPowers,
        compact: bool,
    ) -> Result<Self> {
        ensure(
            (2..=256).contains(&capacity) && capacity.is_power_of_two(),
            "unsupported prefix laboratory capacity",
        )?;
        ensure(
            primary.degree() >= capacity && authentication.degree() >= capacity,
            "insufficient public-powers degree",
        )?;
        let points = integer_points(capacity);
        let denominators = derivatives(&points);
        let auth_points = integer_points(capacity + 1);
        let g1 = primary.g1_powers()[0];
        let g2 = primary.g2_powers()[0];
        let tau_g2 = primary.g2_powers()[1];
        let auth_tau_g2 = authentication.g2_powers()[1];
        ensure(
            points.iter().all(|i| (g2 * i).into_affine() != tau_g2)
                && auth_points
                    .iter()
                    .all(|i| (g2 * i).into_affine() != auth_tau_g2),
            "setup secret lies in an evaluation domain",
        )?;
        let domain = domain_polynomial(&points);
        let mut basis = Vec::with_capacity(capacity);
        let mut diagonal = Vec::with_capacity(capacity);
        for (point, denominator) in points.iter().zip(&denominators) {
            let mut coefficients = coefficient_basis(&domain, *point, *denominator)?;
            basis.push(commit_g1(primary, &coefficients));
            coefficients[0] -= Fr::from(1u64);
            let (quotient, remainder) = divide_linear(&coefficients, *point);
            ensure(remainder.is_zero(), "diagonal division was not exact")?;
            diagonal.push(commit_g1(primary, &quotient));
        }

        let mut product = vec![Fr::from(1u64)];
        let mut divisors = vec![g2];
        for point in &points {
            product = multiply_linear(&product, *point);
            divisors.push(commit_g2(primary, &product));
        }
        // Independent KZG setup authenticates the static G2 table's encodings.
        // This avoids silently charging O(capacity) public storage to each client.
        let auth_values: Vec<_> = divisors.iter().map(|d| scalar(&encode_g2(d))).collect();
        let auth_domain = domain_polynomial(&auth_points);
        let mut auth_polynomial = vec![Fr::zero(); capacity + 1];
        for ((point, denominator), value) in auth_points
            .iter()
            .zip(derivatives(&auth_points))
            .zip(&auth_values)
        {
            let basis = coefficient_basis(&auth_domain, *point, denominator)?;
            for (out, coefficient) in auth_polynomial.iter_mut().zip(basis) {
                *out += *value * coefficient;
            }
        }
        let divisor_commitment = commit_g1(authentication, &auth_polynomial);
        let mut divisor_proofs = Vec::with_capacity(capacity + 1);
        for (value, point) in auth_values.iter().zip(&auth_points) {
            let mut numerator = auth_polynomial.clone();
            numerator[0] -= value;
            let (quotient, remainder) = divide_linear(&numerator, *point);
            ensure(remainder.is_zero(), "authentication division was not exact")?;
            divisor_proofs.push(OpeningProof {
                witness: commit_g1(authentication, &quotient),
            });
        }
        // The tail is linear-sized. Stream the quadratic legacy table encoding
        // below so compact derivation never materializes that table or byte string.
        let mut encoded = Vec::new();
        divisors
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        auth_tau_g2
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        tau_g2
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        diagonal
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        divisor_commitment
            .serialize_compressed(&mut encoded)
            .expect("Vec serialization");
        let table_bytes =
            8 + 8 * (capacity + 1) + g1.compressed_size() * capacity * (capacity + 1) / 2;
        let encoded_bytes = table_bytes + encoded.len();
        let tag = b"experimental-prefix-parameters";
        let mut context_hash = Sha256::new();
        context_hash.update(b"ATS/v2\0");
        context_hash.update((tag.len() as u64).to_be_bytes());
        context_hash.update(tag);
        context_hash.update(8_u64.to_be_bytes());
        context_hash.update((capacity as u64).to_be_bytes());
        context_hash.update((encoded_bytes as u64).to_be_bytes());
        let mut row_bytes = Vec::new();
        ((capacity + 1) as u64)
            .serialize_compressed(&mut row_bytes)
            .expect("hash serialization");
        context_hash.update(&row_bytes);
        let mut streamed_bytes = row_bytes.len();
        let mut quotients = Vec::new();
        let mut prefix_diagonal = compact.then(Vec::new);
        let mut row = basis;
        for m in 0..capacity {
            row_bytes.clear();
            row.serialize_compressed(&mut row_bytes)
                .expect("hash serialization");
            context_hash.update(&row_bytes);
            streamed_bytes += row_bytes.len();
            if let Some(diagonal) = &mut prefix_diagonal {
                if m == 0 {
                    quotients.push(row.clone());
                } else {
                    diagonal.push(row[0]);
                }
            }
            let next = (m + 1..capacity)
                .map(|j| {
                    let ratio = denominators[m] / denominators[j];
                    ((row[j - m].into_group() - row[0] * ratio)
                        * (points[j] - points[m]).inverse().expect("distinct roots"))
                    .into_affine()
                })
                .collect();
            if !compact {
                quotients.push(row);
            }
            row = next;
        }
        row_bytes.clear();
        row.serialize_compressed(&mut row_bytes)
            .expect("empty row serialization");
        context_hash.update(&row_bytes);
        streamed_bytes += row_bytes.len();
        if !compact {
            quotients.push(row);
        }
        context_hash.update(&encoded);
        assert_eq!(streamed_bytes + encoded.len(), encoded_bytes);
        let context = context_hash.finalize().into();
        let verifier = PrefixVerifier {
            opening: IntegerKey {
                capacity,
                g1,
                g2,
                tau_g2,
            },
            divisor_key: IntegerKey {
                capacity: capacity + 1,
                g1,
                g2,
                tau_g2: auth_tau_g2,
            },
            divisor_commitment,
            context,
        };
        Ok(Self {
            verifier,
            points,
            derivatives: denominators,
            diagonal,
            opening_updates: None,
            quotients,
            prefix_diagonal,
            divisors,
            divisor_proofs,
            #[cfg(test)]
            monomials: primary.g1_powers()[..capacity].to_vec(),
        })
    }

    pub fn capacity(&self) -> usize {
        self.points.len()
    }

    pub fn verifier_key(&self) -> PrefixVerifier {
        self.verifier.clone()
    }

    pub fn quotient_table_points(&self) -> usize {
        self.quotients.iter().map(Vec::len).sum::<usize>()
            + self.prefix_diagonal.as_ref().map_or(0, Vec::len)
    }

    pub fn uses_compact_prefix_updates(&self) -> bool {
        self.prefix_diagonal.is_some()
    }

    /// Move the public ordinary-witness update arithmetic into an optional cache.
    /// This adds B^2 G1 points, requires no trapdoor, and changes neither the
    /// parameter context nor any commitment/proof. Repeated calls are idempotent.
    /// Cached nodes also normalize their new history rows together on append.
    pub fn precompute_opening_updates(&mut self) {
        if self.opening_updates.is_some() {
            return;
        }
        let rows = (0..self.capacity())
            .map(|changed| {
                let projective: Vec<_> = (0..self.capacity())
                    .map(|opened| self.derive_opening_update(opened, changed))
                    .collect();
                G1Projective::normalize_batch(&projective)
            })
            .collect();
        self.opening_updates = Some(rows);
    }

    pub fn opening_update_table_points(&self) -> usize {
        self.opening_updates
            .as_ref()
            .map_or(0, |rows| rows.iter().map(Vec::len).sum())
    }

    pub(super) fn basis(&self, index: usize) -> G1Affine {
        self.quotients[0][index]
    }

    fn opening_update(&self, opened: usize, changed: usize) -> G1Affine {
        if let Some(rows) = &self.opening_updates {
            return rows[changed][opened];
        }
        self.derive_opening_update(opened, changed).into_affine()
    }

    fn derive_opening_update(&self, opened: usize, changed: usize) -> G1Projective {
        if opened == changed {
            return self.diagonal[opened].into_group();
        }
        let ratio = self.derivatives[opened] / self.derivatives[changed];
        (self.basis(changed).into_group() - self.basis(opened) * ratio)
            * (self.points[changed] - self.points[opened])
                .inverse()
                .expect("distinct roots")
    }

    fn prefix_update(&self, preserved: usize, changed: usize) -> G1Affine {
        if !self.uses_compact_prefix_updates() {
            return self.quotients[preserved][changed - preserved];
        }
        if preserved == changed {
            return self.prefix_diagonal_point(changed);
        }
        let mut point = self.basis(changed);
        for m in 0..preserved {
            point = self.next_prefix_point(changed, m, point);
        }
        point
    }

    fn prefix_diagonal_point(&self, m: usize) -> G1Affine {
        if m == 0 {
            self.basis(0)
        } else {
            self.prefix_diagonal.as_ref().expect("compact prefix table")[m - 1]
        }
    }

    /// Given P[m,j], derive P[m+1,j] from one stored diagonal point.
    fn next_prefix_point(&self, changed: usize, m: usize, previous: G1Affine) -> G1Affine {
        assert!(m < changed);
        if m + 1 == changed {
            return self.prefix_diagonal_point(changed);
        }
        ((previous.into_group()
            - self.prefix_diagonal_point(m) * (self.derivatives[m] / self.derivatives[changed]))
            * (self.points[changed] - self.points[m])
                .inverse()
                .expect("distinct roots"))
        .into_affine()
    }

    fn prefix_column(&self, changed: usize) -> Vec<G1Affine> {
        let mut column = vec![self.basis(changed)];
        for m in 0..changed {
            column.push(self.next_prefix_point(changed, m, column[m]));
        }
        column
    }
}

/// Retains the historical proof rows needed by arbitrary past queries.
/// Completing one child costs O(B) group operations and O(B) additional storage.
pub struct FrozenNode<'a> {
    parameters: &'a PrefixParameters,
    commitments: Vec<G1Affine>,
    openings: Vec<Vec<G1Affine>>,
    suffix_quotients: Vec<Vec<G1Affine>>,
    completed_only: bool,
    live_openings: Option<Vec<G1Affine>>,
}

impl<'a> FrozenNode<'a> {
    pub fn new(parameters: &'a PrefixParameters) -> Self {
        Self {
            parameters,
            commitments: vec![G1Affine::zero()],
            openings: vec![vec![G1Affine::zero(); parameters.capacity()]],
            suffix_quotients: vec![vec![G1Affine::zero()]],
            completed_only: false,
            live_openings: None,
        }
    }

    /// Forest nodes only open already completed positions. Keep their historical
    /// witness rows triangular, and one full working row until the node fills.
    pub(super) fn new_completed(parameters: &'a PrefixParameters) -> Self {
        Self {
            parameters,
            commitments: vec![G1Affine::zero()],
            openings: vec![Vec::new()],
            suffix_quotients: vec![vec![G1Affine::zero()]],
            completed_only: true,
            live_openings: Some(vec![G1Affine::zero(); parameters.capacity()]),
        }
    }

    pub fn len(&self) -> usize {
        self.commitments.len() - 1
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn retained_group_elements(&self) -> usize {
        self.commitments.len()
            + self.openings.iter().map(Vec::len).sum::<usize>()
            + self.suffix_quotients.iter().map(Vec::len).sum::<usize>()
            + self.live_openings.as_ref().map_or(0, Vec::len)
    }

    pub fn freeze(&mut self, value: Fr) -> Result<()> {
        let changed = self.len();
        ensure(changed < self.parameters.capacity(), "node is full")?;
        if self.parameters.opening_updates.is_some() {
            return self.freeze_precomputed(value);
        }
        let commitment = (self.commitments[changed].into_group()
            + self.parameters.basis(changed) * value)
            .into_affine();
        let previous_openings = self
            .live_openings
            .as_ref()
            .unwrap_or(&self.openings[changed]);
        let prefix_column = self
            .parameters
            .uses_compact_prefix_updates()
            .then(|| self.parameters.prefix_column(changed));
        let openings: Vec<_> = previous_openings
            .iter()
            .enumerate()
            .map(|(i, old)| {
                (old.into_group() + self.parameters.opening_update(i, changed) * value)
                    .into_affine()
            })
            .collect();
        let mut suffix = self.suffix_quotients[changed]
            .iter()
            .enumerate()
            .map(|(m, old)| {
                let update = prefix_column.as_ref().map_or_else(
                    || self.parameters.prefix_update(m, changed),
                    |column| column[m],
                );
                (old.into_group() + update * value).into_affine()
            })
            .collect::<Vec<_>>();
        suffix.push(G1Affine::zero());
        self.retain_row(commitment, openings, suffix);
        Ok(())
    }

    fn freeze_precomputed(&mut self, value: Fr) -> Result<()> {
        let changed = self.len();
        let width = self.parameters.capacity();
        let previous = self
            .live_openings
            .as_ref()
            .unwrap_or(&self.openings[changed]);
        let prefix_column = self
            .parameters
            .uses_compact_prefix_updates()
            .then(|| self.parameters.prefix_column(changed));
        // Include every row in one normalization. This handles zero points and
        // cancellation using arkworks' batch inversion, without changing values.
        let mut row = Vec::with_capacity(1 + width + changed + 1);
        row.push(self.commitments[changed].into_group() + self.parameters.basis(changed) * value);
        row.extend(
            previous.iter().enumerate().map(|(i, old)| {
                old.into_group() + self.parameters.opening_update(i, changed) * value
            }),
        );
        row.extend(
            self.suffix_quotients[changed]
                .iter()
                .enumerate()
                .map(|(m, old)| {
                    let update = prefix_column.as_ref().map_or_else(
                        || self.parameters.prefix_update(m, changed),
                        |column| column[m],
                    );
                    old.into_group() + update * value
                }),
        );
        let mut normalized = G1Projective::normalize_batch(&row);
        let commitment = normalized[0];
        let mut suffix = normalized.split_off(1 + width);
        let openings = normalized[1..].to_vec();
        suffix.push(G1Affine::zero());
        self.retain_row(commitment, openings, suffix);
        Ok(())
    }

    fn retain_row(&mut self, commitment: G1Affine, openings: Vec<G1Affine>, suffix: Vec<G1Affine>) {
        let changed = self.len();
        self.commitments.push(commitment);
        if self.completed_only && changed + 1 < self.parameters.capacity() {
            self.openings.push(openings[..=changed].to_vec());
            self.live_openings = Some(openings);
        } else {
            self.openings.push(openings);
            self.live_openings = None;
        }
        self.suffix_quotients.push(suffix);
    }

    fn validate(&self, boundary: Boundary) -> Result<()> {
        ensure(boundary.completed <= self.len(), "unavailable node history")?;
        ensure(
            !self.completed_only || boundary.active.is_none(),
            "completed-only node cannot have an active child",
        )?;
        ensure(
            boundary.active.is_none() || boundary.completed < self.parameters.capacity(),
            "active child beyond node capacity",
        )
    }

    pub fn commitment(&self, boundary: Boundary) -> Result<Commitment> {
        self.validate(boundary)?;
        let mut commitment = self.commitments[boundary.completed].into_group();
        if let Some(value) = boundary.active {
            commitment += self.parameters.basis(boundary.completed) * value;
        }
        Ok(commitment.into_affine())
    }

    pub fn open(&self, boundary: Boundary, index: usize) -> Result<OpeningProof> {
        self.validate(boundary)?;
        ensure(
            index < self.parameters.capacity(),
            "node index exceeds capacity",
        )?;
        ensure(
            !self.completed_only || index < boundary.completed,
            "unoccupied completed-only opening",
        )?;
        let mut witness = self.openings[boundary.completed][index].into_group();
        if let Some(value) = boundary.active {
            witness += self.parameters.opening_update(index, boundary.completed) * value;
        }
        Ok(OpeningProof {
            witness: witness.into_affine(),
        })
    }

    fn suffix(&self, boundary: Boundary, preserved: usize) -> Result<G1Projective> {
        self.validate(boundary)?;
        ensure(
            preserved <= boundary.completed,
            "prefix includes active child",
        )?;
        let mut quotient = self.suffix_quotients[boundary.completed][preserved].into_group();
        if let Some(value) = boundary.active {
            quotient += self.parameters.prefix_update(preserved, boundary.completed) * value;
        }
        Ok(quotient)
    }

    pub fn prove_prefix(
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

    fn dense_commit(p: &PrefixParameters, coefficients: &[Fr]) -> G1Affine {
        G1Projective::msm_unchecked(&p.monomials[..coefficients.len()], coefficients).into_affine()
    }

    // Independent, deliberately slow coefficient interpolation for reference tests.
    fn interpolate(points: &[Fr], values: &[Fr]) -> Vec<Fr> {
        let mut output = vec![Fr::zero(); points.len()];
        for (i, value) in values.iter().enumerate() {
            let mut coefficients = vec![Fr::from(1u64)];
            let mut denominator = Fr::from(1u64);
            for (j, point) in points.iter().enumerate() {
                if i == j {
                    continue;
                }
                let mut next = vec![Fr::zero(); coefficients.len() + 1];
                for (degree, coefficient) in coefficients.iter().enumerate() {
                    next[degree] -= *coefficient * point;
                    next[degree + 1] += coefficient;
                }
                coefficients = next;
                denominator *= points[i] - point;
            }
            for (output, coefficient) in output.iter_mut().zip(coefficients) {
                *output += coefficient * (*value / denominator);
            }
        }
        output
    }

    fn divide_linear(coefficients: &[Fr], point: Fr) -> (Vec<Fr>, Fr) {
        let mut quotient = vec![Fr::zero(); coefficients.len() - 1];
        let mut remainder = *coefficients.last().unwrap();
        for i in (1..coefficients.len()).rev() {
            quotient[i - 1] = remainder;
            remainder = coefficients[i - 1] + point * remainder;
        }
        (quotient, remainder)
    }

    fn known_powers(degree: usize, secret: Fr) -> PublicPowers {
        let powers: Vec<_> = (0..=degree).map(|i| secret.pow([i as u64])).collect();
        PublicPowers::from_points(
            powers
                .iter()
                .map(|x| (G1Affine::generator() * x).into_affine())
                .collect(),
            powers
                .iter()
                .map(|x| (G2Affine::generator() * x).into_affine())
                .collect(),
        )
        .unwrap()
    }

    #[test]
    fn compact_prefix_columns_match_secret_evaluations_and_legacy_context() {
        let tau = Fr::from(101u64);
        let primary = known_powers(32, tau);
        let authentication = known_powers(32, Fr::from(211u64));
        let mut cells = 0;
        for width in [2, 4, 8, 16, 32] {
            let full =
                PrefixParameters::from_public_powers(width, &primary, &authentication).unwrap();
            let compact =
                PrefixParameters::from_public_powers_compact(width, &primary, &authentication)
                    .unwrap();
            assert!(!full.uses_compact_prefix_updates());
            assert!(compact.uses_compact_prefix_updates());
            assert_eq!(full.quotient_table_points(), width * (width + 1) / 2);
            assert_eq!(compact.quotient_table_points(), 2 * width - 1);
            assert_eq!(compact.quotients.len(), 1);
            assert_eq!(compact.opening_update_table_points(), 0);
            assert_eq!(compact.verifier.context, full.verifier.context);
            // Reconstruct the pre-streaming context with the original complete
            // nested-vector serialization and the shared framing function.
            let mut encoded = Vec::new();
            full.quotients.serialize_compressed(&mut encoded).unwrap();
            full.divisors.serialize_compressed(&mut encoded).unwrap();
            full.verifier
                .divisor_key
                .tau_g2
                .serialize_compressed(&mut encoded)
                .unwrap();
            full.verifier
                .opening
                .tau_g2
                .serialize_compressed(&mut encoded)
                .unwrap();
            full.diagonal.serialize_compressed(&mut encoded).unwrap();
            full.verifier
                .divisor_commitment
                .serialize_compressed(&mut encoded)
                .unwrap();
            assert_eq!(
                full.verifier.context,
                hash::tagged(
                    b"experimental-prefix-parameters",
                    &[&(width as u64).to_be_bytes(), &encoded]
                )
            );
            assert_eq!(compact.divisors, full.divisors);
            assert_eq!(compact.diagonal, full.diagonal);
            for (a, b) in compact.divisor_proofs.iter().zip(&full.divisor_proofs) {
                assert_eq!(a.witness, b.witness);
            }
            let evaluations = lagrange_values(&full.points, &full.derivatives, tau);
            for (j, value) in evaluations.iter().enumerate() {
                let column = compact.prefix_column(j);
                assert_eq!(column.len(), j + 1);
                let mut divisor = Fr::from(1u64);
                for (m, point) in column.iter().enumerate() {
                    let expected = (G1Affine::generator() * (*value / divisor)).into_affine();
                    assert_eq!(*point, expected);
                    assert_eq!(*point, full.prefix_update(m, j));
                    assert_eq!(*point, compact.prefix_update(m, j));
                    divisor *= tau - full.points[m];
                    cells += 1;
                }
            }
        }
        assert_eq!(cells, 713);
    }

    #[test]
    fn compact_prefix_preserves_all_binary_active_child_histories() {
        let primary = known_powers(4, Fr::from(101u64));
        let authentication = known_powers(4, Fr::from(211u64));
        let (mut commitments, mut openings, mut suffixes) = (0, 0, 0);
        for cached in [false, true] {
            let mut full =
                PrefixParameters::from_public_powers(4, &primary, &authentication).unwrap();
            let mut compact =
                PrefixParameters::from_public_powers_compact(4, &primary, &authentication).unwrap();
            if cached {
                full.precompute_opening_updates();
                compact.precompute_opening_updates();
            }
            for mask in 0..16 {
                let mut a = FrozenNode::new(&full);
                let mut b = FrozenNode::new(&compact);
                for j in 0..4 {
                    let value = Fr::from((mask >> j & 1) as u64);
                    a.freeze(value).unwrap();
                    b.freeze(value).unwrap();
                    assert_eq!(a.commitments, b.commitments);
                    assert_eq!(a.openings, b.openings);
                    assert_eq!(a.suffix_quotients, b.suffix_quotients);
                    for completed in 0..=j + 1 {
                        for active in [None, Some(Fr::from(7u64))] {
                            if completed == 4 && active.is_some() {
                                continue;
                            }
                            let boundary = Boundary { completed, active };
                            assert_eq!(
                                a.commitment(boundary).unwrap(),
                                b.commitment(boundary).unwrap()
                            );
                            commitments += 1;
                            for i in 0..4 {
                                assert_eq!(
                                    a.open(boundary, i).unwrap().witness,
                                    b.open(boundary, i).unwrap().witness
                                );
                                openings += 1;
                            }
                            for m in 0..=completed {
                                assert_eq!(
                                    a.suffix(boundary, m).unwrap(),
                                    b.suffix(boundary, m).unwrap()
                                );
                                suffixes += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!((commitments, openings, suffixes), (864, 3456, 2016));
    }

    #[test]
    fn public_derivation_matches_independent_secret_evaluation() {
        let tau = Fr::from(101u64);
        let alpha = Fr::from(211u64);
        for width in [2, 4, 8] {
            let primary = known_powers(width, tau);
            let authentication = known_powers(width, alpha);
            let p = PrefixParameters::from_public_powers(width, &primary, &authentication).unwrap();
            let expected = lagrange_values(&p.points, &p.derivatives, tau);
            for (i, value) in expected.iter().enumerate() {
                assert_eq!(p.basis(i), (G1Affine::generator() * value).into_affine());
                assert_eq!(
                    p.diagonal[i],
                    (G1Affine::generator() * ((*value - Fr::from(1u64)) / (tau - p.points[i])))
                        .into_affine()
                );
            }
            let mut divisor = Fr::from(1u64);
            for m in 0..=width {
                assert_eq!(
                    p.divisors[m],
                    (G2Affine::generator() * divisor).into_affine()
                );
                for (j, value) in expected.iter().enumerate().skip(m) {
                    assert_eq!(
                        p.quotients[m][j - m],
                        (G1Affine::generator() * (*value / divisor)).into_affine()
                    );
                }
                if m < width {
                    divisor *= tau - p.points[m];
                }
            }
            let auth_points = integer_points(width + 1);
            let weights = lagrange_values(&auth_points, &derivatives(&auth_points), alpha);
            let values: Vec<_> = p.divisors.iter().map(|d| scalar(&encode_g2(d))).collect();
            let evaluation: Fr = values.iter().zip(weights).map(|(v, w)| *v * w).sum();
            assert_eq!(
                p.verifier.divisor_commitment,
                (G1Affine::generator() * evaluation).into_affine()
            );
            for (i, value) in values.iter().enumerate() {
                assert_eq!(
                    p.divisor_proofs[i].witness,
                    (G1Affine::generator() * ((evaluation - value) / (alpha - auth_points[i])))
                        .into_affine()
                );
            }
        }
        let short = known_powers(1, tau);
        assert!(PrefixParameters::from_public_powers(4, &short, &short).is_err());
        let primary = known_powers(4, tau);
        let authentication = known_powers(4, alpha);
        let domain_secret = known_powers(4, Fr::from(2u64));
        assert!(PrefixParameters::from_public_powers(4, &domain_secret, &authentication).is_err());
        assert!(PrefixParameters::from_public_powers(4, &primary, &domain_secret).is_err());
    }

    #[test]
    fn public_precomputation_preserves_every_node_history() {
        let mut rng = StdRng::seed_from_u64(2801);
        let primary = PublicPowers::insecure_test_setup(8, &mut rng).unwrap();
        let authentication = PublicPowers::insecure_test_setup(8, &mut rng).unwrap();
        for width in [2, 4, 8] {
            let plain =
                PrefixParameters::from_public_powers(width, &primary, &authentication).unwrap();
            let mut cached =
                PrefixParameters::from_public_powers(width, &primary, &authentication).unwrap();
            let context = cached.verifier_key().context();
            assert_eq!(cached.opening_update_table_points(), 0);
            cached.precompute_opening_updates();
            cached.precompute_opening_updates();
            assert_eq!(cached.opening_update_table_points(), width * width);
            assert_eq!(context, cached.verifier_key().context());
            assert_eq!(context, plain.verifier_key().context());
            // Independent coefficient interpolation/division, not the public
            // off-diagonal recurrence used to build the optional table.
            for changed in 0..width {
                let mut evaluations = vec![Fr::zero(); width];
                evaluations[changed] = Fr::from(1u64);
                let polynomial = interpolate(&plain.points, &evaluations);
                for (opened, value) in evaluations.iter().enumerate() {
                    let mut numerator = polynomial.clone();
                    numerator[0] -= value;
                    let (quotient, remainder) = divide_linear(&numerator, plain.points[opened]);
                    assert!(remainder.is_zero());
                    assert_eq!(
                        cached.opening_update(opened, changed),
                        dense_commit(&plain, &quotient)
                    );
                }
            }
            for completed_only in [false, true] {
                for pattern in 0..3 {
                    let values: Vec<_> = (0..width)
                        .map(|_| match pattern {
                            0 => Fr::zero(),
                            1 => Fr::from(1u64),
                            _ => Fr::rand(&mut rng),
                        })
                        .collect();
                    let mut a = if completed_only {
                        FrozenNode::new_completed(&plain)
                    } else {
                        FrozenNode::new(&plain)
                    };
                    let mut b = if completed_only {
                        FrozenNode::new_completed(&cached)
                    } else {
                        FrozenNode::new(&cached)
                    };
                    for value in &values {
                        a.freeze(*value).unwrap();
                        b.freeze(*value).unwrap();
                        assert_eq!(a.commitments, b.commitments);
                        assert_eq!(a.openings, b.openings);
                        assert_eq!(a.live_openings, b.live_openings);
                        assert_eq!(a.suffix_quotients, b.suffix_quotients);
                        assert_eq!(a.retained_group_elements(), b.retained_group_elements());
                    }
                    if !completed_only {
                        for completed in 0..width {
                            let boundary = Boundary {
                                completed,
                                active: Some(Fr::rand(&mut rng)),
                            };
                            assert_eq!(
                                a.commitment(boundary).unwrap(),
                                b.commitment(boundary).unwrap()
                            );
                            for index in 0..width {
                                assert_eq!(
                                    a.open(boundary, index).unwrap().witness,
                                    b.open(boundary, index).unwrap().witness
                                );
                            }
                        }
                    }
                    let before = b.retained_group_elements();
                    assert!(b.freeze(Fr::from(1u64)).is_err());
                    assert_eq!(b.retained_group_elements(), before);
                    assert_eq!(a.commitments, b.commitments);
                }
            }
        }
    }

    #[test]
    fn cached_historical_openings_match_dense_polynomials() {
        let p = PrefixParameters::insecure_test_setup(8, &mut StdRng::seed_from_u64(701)).unwrap();
        let vk = p.verifier_key();
        let mut node = FrozenNode::new(&p);
        let values: Vec<_> = (1..=8u64).map(Fr::from).collect();
        for value in &values {
            node.freeze(*value).unwrap();
        }
        assert_eq!(p.quotient_table_points(), 36);
        for completed in 0..=8 {
            for active in [None, Some(Fr::from(99u64))] {
                if completed == 8 && active.is_some() {
                    continue;
                }
                let boundary = Boundary { completed, active };
                let mut evaluations = vec![Fr::zero(); 8];
                evaluations[..completed].copy_from_slice(&values[..completed]);
                if let Some(value) = active {
                    evaluations[completed] = value;
                }
                let coefficients = interpolate(&p.points, &evaluations);
                let commitment = node.commitment(boundary).unwrap();
                assert_eq!(commitment, dense_commit(&p, &coefficients));
                for (i, value) in evaluations.iter().enumerate() {
                    let proof = node.open(boundary, i).unwrap();
                    let (quotient, remainder) = divide_linear(&coefficients, p.points[i]);
                    assert_eq!(remainder, *value);
                    assert_eq!(proof.witness, dense_commit(&p, &quotient));
                    vk.verify_opening(&commitment, i, *value, &proof).unwrap();
                }
            }
        }
    }

    #[test]
    fn prefix_quotients_match_dense_division_and_detached_verification() {
        let p = PrefixParameters::insecure_test_setup(8, &mut StdRng::seed_from_u64(702)).unwrap();
        let vk = p.verifier_key();
        let mut node = FrozenNode::new(&p);
        for i in 1..=8u64 {
            node.freeze(Fr::from(i)).unwrap();
        }
        let mut detached = Vec::new();
        for old_size in 0..=8 {
            for new_size in old_size..=8 {
                let old = Boundary {
                    completed: old_size,
                    active: None,
                };
                let new = Boundary {
                    completed: new_size,
                    active: None,
                };
                let proof = node.prove_prefix(old, new, old_size).unwrap();
                if let PrefixProof::Proper(inner) = &proof {
                    let values: Vec<_> = (0..8)
                        .map(|i| {
                            if i >= old_size && i < new_size {
                                Fr::from(i as u64 + 1)
                            } else {
                                Fr::zero()
                            }
                        })
                        .collect();
                    let mut coefficients = interpolate(&p.points, &values);
                    for point in &p.points[..old_size] {
                        let (next, remainder) = divide_linear(&coefficients, *point);
                        assert!(remainder.is_zero());
                        coefficients = next;
                    }
                    assert_eq!(inner.quotient, dense_commit(&p, &coefficients));
                }
                detached.push((
                    node.commitment(old).unwrap(),
                    node.commitment(new).unwrap(),
                    old_size,
                    proof,
                ));
            }
        }
        drop(node);
        drop(p);
        for (old, new, size, proof) in detached {
            vk.verify_prefix(&old, &new, size, &proof).unwrap();
        }
    }

    #[test]
    fn prefix_checks_bind_divisor_length_and_both_endpoints() {
        let p = PrefixParameters::insecure_test_setup(8, &mut StdRng::seed_from_u64(703)).unwrap();
        let vk = p.verifier_key();
        let mut node = FrozenNode::new(&p);
        for i in 1..=8u64 {
            node.freeze(Fr::from(i)).unwrap();
        }
        let old = Boundary {
            completed: 3,
            active: Some(Fr::from(27u64)),
        };
        let new = Boundary {
            completed: 6,
            active: Some(Fr::from(28u64)),
        };
        let a = node.commitment(old).unwrap();
        let b = node.commitment(new).unwrap();
        let proof = node.prove_prefix(old, new, 3).unwrap();
        vk.verify_prefix(&a, &b, 3, &proof).unwrap();
        let changed = (b.into_group() + p.basis(0)).into_affine();
        assert!(vk.verify_prefix(&a, &changed, 3, &proof).is_err());
        assert!(vk.verify_prefix(&changed, &b, 3, &proof).is_err());
        assert!(vk.verify_prefix(&a, &b, 4, &proof).is_err());
        assert!(vk.verify_prefix(&a, &b, 9, &proof).is_err());
        let mut altered = proof.clone();
        if let PrefixProof::Proper(inner) = &mut altered {
            inner.divisor = p.divisors[4];
        }
        assert!(vk.verify_prefix(&a, &b, 3, &altered).is_err());
        assert!(vk.verify_prefix(&a, &b, 8, &PrefixProof::Equal).is_err());
        let retained = node.retained_group_elements();
        assert!(node.freeze(Fr::from(9u64)).is_err());
        assert_eq!(retained, node.retained_group_elements());
        assert!(
            node.commitment(Boundary {
                completed: 8,
                active: Some(Fr::from(1u64))
            })
            .is_err()
        );
    }
}
