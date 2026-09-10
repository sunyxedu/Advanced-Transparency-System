//! Public polynomial bases and immutable completed coset blocks.
//! Arithmetic research only: the enclosing example uses an insecure setup fixture.
use ark_bls12_381::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::{Field, One, Zero};
use ark_poly::EvaluationDomain;
use ats_projector_prefix_screen::PublicSetup;

pub struct Basis {
    pub start: usize,
    pub size: usize,
    pub a: Fr,
    pub weight: Fr,
    pub r: Vec<G1Affine>,
    pub extent: Vec<G1Affine>,
}

pub struct BlockSetup {
    pub n: usize,
    pub permutation: Vec<usize>,
    pub bases: Vec<Option<Basis>>,
    pub masks: Vec<G2Affine>,
}

impl BlockSetup {
    pub fn new(setup: &PublicSetup) -> Self {
        let n = setup.n;
        assert!(n >= 2 && n.is_power_of_two());
        let permutation: Vec<_> = (0..n)
            .map(|i| i.reverse_bits() >> (usize::BITS - n.trailing_zeros()))
            .collect();
        let mut masks = vec![G2Projective::zero()];
        for &i in &permutation {
            masks.push(*masks.last().unwrap() + setup.lagrange_g2[i]);
        }
        let mut result = Self {
            n,
            permutation,
            bases: (0..2 * n).map(|_| None).collect(),
            masks: G2Projective::normalize_batch(&masks),
        };
        result.bases[1] = Some(Basis {
            start: 0,
            size: n,
            a: Fr::one(),
            weight: Fr::one(),
            r: setup.pk.powers_of_g1[..n].to_vec(),
            extent: Vec::new(), // The full-domain extent polynomial is zero.
        });
        result.descend(setup, 1);
        result
    }

    fn descend(&mut self, setup: &PublicSetup, node: usize) {
        let parent = self.bases[node].as_ref().unwrap();
        if parent.size == 1 {
            return;
        }
        let d = parent.size / 2;
        let start = parent.start;
        let h = setup.domain.element(self.permutation[start]);
        let a = h.pow([d as u64]);
        assert_eq!(a.square(), parent.a);
        let twice_a = a + a;
        let inverse = twice_a.inverse().unwrap();
        let mut left_r = Vec::with_capacity(d);
        let mut right_r = Vec::with_capacity(d);
        for k in 0..d {
            let low = parent.r[k] * a;
            let high = parent.r[k + d].into_group();
            left_r.push(high + low);
            right_r.push(high - low);
        }
        let mut left_e = Vec::with_capacity(2 * d);
        let mut right_e = Vec::with_capacity(2 * d);
        for k in 0..2 * d {
            let (outer, middle) = if parent.extent.is_empty() {
                (G1Projective::zero(), G1Projective::zero())
            } else {
                (
                    parent.extent[k + 2 * d].into_group() + parent.extent[k] * a.square(),
                    parent.extent[k + d] * twice_a,
                )
            };
            let monomial = setup.pk.powers_of_g1[k].into_group();
            left_e.push((outer + middle + monomial) * inverse);
            right_e.push(-(outer - middle + monomial) * inverse);
        }
        let weight = Fr::from(d as u64) * Fr::from(self.n as u64).inverse().unwrap() * a;
        self.bases[2 * node] = Some(Basis {
            start,
            size: d,
            a,
            weight,
            r: G1Projective::normalize_batch(&left_r),
            extent: G1Projective::normalize_batch(&left_e),
        });
        self.bases[2 * node + 1] = Some(Basis {
            start: start + d,
            size: d,
            a: -a,
            weight: -weight,
            r: G1Projective::normalize_batch(&right_r),
            extent: G1Projective::normalize_batch(&right_e),
        });
        self.descend(setup, 2 * node);
        self.descend(setup, 2 * node + 1);
    }

    pub fn group_elements(&self) -> usize {
        self.bases
            .iter()
            .flatten()
            .map(|b| b.r.len() + b.extent.len())
            .sum()
    }

    pub fn cover(&self, lo: usize, hi: usize) -> Vec<usize> {
        assert!(lo <= hi && hi <= self.n);
        let mut result = Vec::new();
        self.cover_node(1, lo, hi, &mut result);
        result
    }

    fn cover_node(&self, node: usize, lo: usize, hi: usize, result: &mut Vec<usize>) {
        let b = self.bases[node].as_ref().unwrap();
        if hi <= b.start || b.start + b.size <= lo {
            return;
        }
        if lo <= b.start && b.start + b.size <= hi {
            result.push(node);
        } else {
            self.cover_node(node * 2, lo, hi, result);
            self.cover_node(node * 2 + 1, lo, hi, result);
        }
    }
}

pub struct Archive {
    pub version: usize,
    pub coefficients: Vec<Option<Vec<Fr>>>,
    pub roots: Vec<G1Affine>,
    pub coefficient_writes: usize,
}

impl Archive {
    pub fn new(n: usize) -> Self {
        Self {
            version: 0,
            coefficients: vec![None; 2 * n],
            roots: vec![G1Affine::zero()],
            coefficient_writes: 0,
        }
    }

    pub fn append(&mut self, public: &PublicSetup, blocks: &BlockSetup, value: Fr) {
        assert!(self.version < blocks.n);
        let i = self.version;
        let root = self.roots[i].into_group() + public.pk.l_of_g1[blocks.permutation[i]] * value;
        self.roots.push(root.into_affine());
        let mut node = blocks.n + i;
        let leaf = blocks.bases[node].as_ref().unwrap();
        self.coefficients[node] = Some(vec![value * leaf.weight]);
        self.coefficient_writes += 1;
        while node % 2 == 1 {
            node /= 2;
            let left = self.coefficients[node * 2].as_ref().unwrap();
            let right = self.coefficients[node * 2 + 1].as_ref().unwrap();
            let a = blocks.bases[node * 2].as_ref().unwrap().a;
            let d = left.len();
            let mut joined = vec![Fr::zero(); 2 * d];
            for k in 0..d {
                joined[k] = a * (left[k] - right[k]);
                joined[k + d] = left[k] + right[k];
            }
            self.coefficient_writes += joined.len();
            self.coefficients[node] = Some(joined);
            if node == 1 {
                break;
            }
        }
        self.version += 1;
    }

    pub fn field_elements(&self) -> usize {
        self.coefficients.iter().flatten().map(Vec::len).sum()
    }

    pub fn prefix(&self, blocks: &BlockSetup, m: usize, n: usize) -> ProofWork {
        assert!(m <= n && n <= self.version);
        let mut parts: Vec<_> = blocks.cover(0, m).into_iter().map(|b| (b, true)).collect();
        parts.extend(blocks.cover(m, n).into_iter().map(|b| (b, false)));
        self.project(blocks, &parts)
    }

    pub fn point(&self, blocks: &BlockSetup, i: usize, n: usize) -> ProofWork {
        assert!(i < n && n <= self.version);
        let mut parts: Vec<_> = blocks.cover(0, i).into_iter().map(|b| (b, false)).collect();
        parts.push((blocks.n + i, true));
        parts.extend(blocks.cover(i + 1, n).into_iter().map(|b| (b, false)));
        self.project(blocks, &parts)
    }

    fn project(&self, blocks: &BlockSetup, parts: &[(usize, bool)]) -> ProofWork {
        let mut coefficients: Vec<Vec<Fr>> = parts
            .iter()
            .map(|(id, _)| vec![Fr::zero(); blocks.bases[*id].as_ref().unwrap().size])
            .collect();
        let mut pair_count = 0;
        let mut pair_coefficient_visits = 0;
        for j in 0..parts.len() {
            for k in j + 1..parts.len() {
                if !parts[j].1 && !parts[k].1 {
                    continue;
                }
                let (large, small) = if coefficients[j].len() >= coefficients[k].len() {
                    (j, k)
                } else {
                    (k, j)
                };
                let a = blocks.bases[parts[large].0].as_ref().unwrap();
                let b = blocks.bases[parts[small].0].as_ref().unwrap();
                let fa = self.coefficients[parts[large].0].as_ref().unwrap();
                let fb = self.coefficients[parts[small].0].as_ref().unwrap();
                let mut numerator = vec![Fr::zero(); a.size];
                if parts[small].1 {
                    for (out, value) in numerator.iter_mut().zip(fa) {
                        *out += *value * b.weight;
                    }
                }
                if parts[large].1 {
                    for (out, value) in numerator.iter_mut().zip(fb) {
                        *out += *value * a.weight;
                    }
                }
                let (ca, cb) = split_fraction(a, b, &numerator);
                for (out, value) in coefficients[large].iter_mut().zip(ca) {
                    *out += value;
                }
                for (out, value) in coefficients[small].iter_mut().zip(cb) {
                    *out += value;
                }
                pair_count += 1;
                // A structural work counter, not a count of machine instructions.
                pair_coefficient_visits += a.size;
            }
        }
        let mut bases = Vec::new();
        let mut scalars = Vec::new();
        for (j, &(id, selected)) in parts.iter().enumerate() {
            let b = blocks.bases[id].as_ref().unwrap();
            bases.extend_from_slice(&b.r);
            scalars.extend_from_slice(&coefficients[j]);
            if selected && !b.extent.is_empty() {
                bases.extend_from_slice(&b.extent[..b.size]);
                scalars.extend_from_slice(self.coefficients[id].as_ref().unwrap());
            }
        }
        let msm_terms = bases.len();
        let proof = G1Projective::msm(&bases, &scalars).unwrap().into_affine();
        ProofWork {
            proof,
            blocks: parts.len(),
            pair_count,
            pair_coefficient_visits,
            msm_terms,
        }
    }
}

pub struct ProofWork {
    pub proof: G1Affine,
    pub blocks: usize,
    pub pair_count: usize,
    pub pair_coefficient_visits: usize,
    pub msm_terms: usize,
}

/// P Z/(A_large A_small) = R_large ca + R_small cb.
/// The blocks are disjoint cosets; P has degree less than large.size.
fn split_fraction(large: &Basis, small: &Basis, p: &[Fr]) -> (Vec<Fr>, Vec<Fr>) {
    let b = large.size;
    let d = small.size;
    assert!(b >= d && b % d == 0 && p.len() == b);
    let t = small.a.pow([(b / d) as u64]) - large.a;
    let inverse = t
        .inverse()
        .expect("disjoint cosets have coprime annihilators");
    let mut remainder = p.to_vec();
    let mut ca = vec![Fr::zero(); b];
    for k in (d..b).rev() {
        let value = remainder[k];
        ca[k - d] = value;
        remainder[k - d] += value * small.a;
        remainder[k] = Fr::zero();
    }
    let cb: Vec<_> = remainder[..d].iter().map(|v| *v * inverse).collect();
    let mut power = Fr::one();
    for j in 0..b / d {
        let offset = b - d - j * d;
        for k in 0..d {
            ca[offset + k] -= cb[k] * power;
        }
        power *= small.a;
    }
    (ca, cb)
}

pub fn natural_values(blocks: &BlockSetup, values: &[Fr], n: usize) -> Vec<Fr> {
    let mut result = vec![Fr::zero(); blocks.n];
    for i in 0..n {
        result[blocks.permutation[i]] = values[i];
    }
    result
}
