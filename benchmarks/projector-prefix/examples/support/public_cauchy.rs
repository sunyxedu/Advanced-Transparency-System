//! Query-specific projector coefficients from the public Cauchy update identity.
//! Only the original linear-size group key is used by these proving functions.
use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{CurveGroup, VariableBaseMSM};
use ark_ff::{Field, One, Zero, batch_inversion};
use ark_poly::EvaluationDomain;
use ats_projector_prefix_screen::PublicSetup;

pub struct PublicCauchy {
    pub kernel: Vec<Fr>,
    pub spectrum: Vec<Fr>,
}

impl PublicCauchy {
    pub fn new(public: &PublicSetup) -> Self {
        let roots: Vec<_> = public.domain.elements().collect();
        let mut inverse: Vec<_> = roots.iter().map(|h| Fr::one() - h).collect();
        batch_inversion(&mut inverse); // The zero denominator remains zero.
        let n_inverse = Fr::from(public.n as u64).inverse().unwrap();
        let kernel: Vec<_> = roots
            .iter()
            .zip(inverse)
            .map(|(h, inv)| *h * n_inverse * inv)
            .collect();
        let reversed: Vec<_> = (0..public.n)
            .map(|d| kernel[(public.n - d) % public.n])
            .collect();
        let spectrum = public.domain.fft(&reversed);
        Self { kernel, spectrum }
    }

    pub fn apply(&self, public: &PublicSetup, values: &[Fr]) -> Vec<Fr> {
        assert_eq!(values.len(), public.n);
        let mut frequency = public.domain.fft(values);
        for (value, weight) in frequency.iter_mut().zip(&self.spectrum) {
            *value *= weight;
        }
        public.domain.ifft(&frequency)
    }

    pub fn prefix(
        &self,
        public: &PublicSetup,
        permutation: &[usize],
        values: &[Fr],
        m: usize,
        n: usize,
    ) -> G1Affine {
        assert!(m <= n && n <= public.n);
        let mut natural = vec![Fr::zero(); public.n];
        let mut mask = vec![Fr::zero(); public.n];
        for i in 0..n {
            natural[permutation[i]] = values[i];
        }
        for &i in &permutation[..m] {
            mask[i] = Fr::one();
        }
        let weighted_values = self.apply(public, &natural);
        let weighted_mask = self.apply(public, &mask);
        let mut bases = Vec::with_capacity(n + m);
        let mut scalars = Vec::with_capacity(n + m);
        for i in 0..n {
            let k = permutation[i];
            bases.push(public.pk.l_of_g1[k]);
            scalars.push(mask[k] * weighted_values[k] + values[i] * weighted_mask[k]);
        }
        for i in 0..m {
            bases.push(public.diagonal_g1[permutation[i]]);
            scalars.push(values[i]);
        }
        G1Projective::msm(&bases, &scalars).unwrap().into_affine()
    }

    pub fn point(
        &self,
        public: &PublicSetup,
        permutation: &[usize],
        values: &[Fr],
        i: usize,
        n: usize,
    ) -> G1Affine {
        assert!(i < n && n <= public.n);
        let index = permutation[i];
        let mut weighted_value = Fr::zero();
        let mut bases = Vec::with_capacity(n + 1);
        let mut scalars = Vec::with_capacity(n + 1);
        for j in 0..n {
            let k = permutation[j];
            weighted_value += values[j] * self.kernel[(public.n + k - index) % public.n];
            bases.push(public.pk.l_of_g1[k]);
            scalars.push(values[j] * self.kernel[(public.n + index - k) % public.n]);
        }
        scalars[i] += weighted_value;
        bases.push(public.diagonal_g1[index]);
        scalars.push(values[i]);
        G1Projective::msm(&bases, &scalars).unwrap().into_affine()
    }
}
