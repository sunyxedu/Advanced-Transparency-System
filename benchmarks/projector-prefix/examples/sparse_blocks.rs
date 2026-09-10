//! Historical point/prefix arithmetic with completed coset blocks.
#![forbid(unsafe_code)]
#[path = "support/blocks.rs"]
mod blocks;

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, pairing::Pairing};
use ark_ff::{Field, One, PrimeField, Zero};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ats_projector_prefix_screen::{PublicSetup, commit_quotient, point_equation};
use blocks::{Archive, BlockSetup, natural_values};
use rand::{RngCore, SeedableRng, rngs::StdRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};
use svc_bench::{asvc, hsvc};

fn mask_values(blocks: &BlockSetup, m: usize) -> Vec<Fr> {
    let mut mask = vec![Fr::zero(); blocks.n];
    for &i in &blocks.permutation[..m] {
        mask[i] = Fr::one();
    }
    mask
}

fn prefix_fft(
    public: &PublicSetup,
    blocks: &BlockSetup,
    values: &[Fr],
    m: usize,
    n: usize,
) -> G1Affine {
    let f = public.domain.ifft(&natural_values(blocks, values, n));
    let h = public.domain.ifft(&mask_values(blocks, m));
    let wide = Radix2EvaluationDomain::<Fr>::new(2 * blocks.n).unwrap();
    let mut product = wide.fft(&f);
    for (x, y) in product.iter_mut().zip(wide.fft(&h)) {
        *x *= y;
    }
    let coefficients = wide.ifft(&product);
    // deg(f H) <= 2N-2: the high coefficients are the exact quotient by X^N-1.
    commit_quotient(public, &coefficients[blocks.n..2 * blocks.n - 1])
}

fn prefix_fk(
    public: &PublicSetup,
    blocks: &BlockSetup,
    values: &[Fr],
    m: usize,
    n: usize,
) -> G1Affine {
    let values = natural_values(blocks, values, n);
    let ordinary = asvc::prove_all_fk(&public.pk, &values);
    let points = hsvc::proofs_from_asvc_fk(&ordinary, blocks.n, public.domain.group_gen);
    blocks.permutation[..m]
        .iter()
        .fold(G1Projective::zero(), |sum, &i| sum + points[i].pi)
        .into_affine()
}

fn point_direct(
    public: &PublicSetup,
    blocks: &BlockSetup,
    values: &[Fr],
    i: usize,
    n: usize,
) -> G1Affine {
    let f = public.domain.ifft(&natural_values(blocks, values, n));
    let z = public.domain.element(blocks.permutation[i]);
    let mut quotient = vec![Fr::zero(); blocks.n - 1];
    let mut carry = f[blocks.n - 1];
    quotient[blocks.n - 2] = carry;
    for k in (1..blocks.n - 1).rev() {
        carry = f[k] + z * carry;
        quotient[k - 1] = carry;
    }
    let scale = z * Fr::from(blocks.n as u64).inverse().unwrap();
    for coefficient in &mut quotient {
        *coefficient *= scale;
    }
    commit_quotient(public, &quotient)
}

fn prefix_check(
    public: &PublicSetup,
    blocks: &BlockSetup,
    archive: &Archive,
    m: usize,
    n: usize,
    proof: G1Affine,
) -> bool {
    Bls12_381::multi_pairing(
        [
            archive.roots[n],
            (-archive.roots[m].into_group()).into_affine(),
            (-proof.into_group()).into_affine(),
        ],
        [blocks.masks[m], public.g2, public.z_g2],
    )
    .is_zero()
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: sparse_blocks CAPACITY PUBLIC_SEED");
    let capacity: usize = args[1].parse().unwrap();
    let seed: u64 = args[2].parse().unwrap();
    assert!(capacity.is_power_of_two() && (8..=2048).contains(&capacity));
    let mut rng = StdRng::seed_from_u64(seed);
    let start = Instant::now();
    let public = PublicSetup::fixture(capacity, &mut rng);
    let fixture_setup_ns = start.elapsed().as_nanos();
    let start = Instant::now();
    let blocks = BlockSetup::new(&public);
    let block_setup_ns = start.elapsed().as_nanos();
    let values: Vec<_> = (0..capacity)
        .map(|_| {
            let mut bytes = [0_u8; 32];
            rng.fill_bytes(&mut bytes);
            Fr::from_le_bytes_mod_order(&bytes)
        })
        .collect();
    let mut archive = Archive::new(capacity);
    let mut appends = Vec::new();
    for (i, &value) in values.iter().enumerate() {
        let before = archive.coefficient_writes;
        let start = Instant::now();
        archive.append(&public, &blocks, value);
        let elapsed = start.elapsed().as_nanos();
        appends.push(json!({"version":i+1,"complete_append_ns":elapsed,"coefficient_writes":archive.coefficient_writes-before}));
    }
    let levels = capacity.trailing_zeros() as usize;
    assert_eq!(archive.field_elements(), capacity * (levels + 1));
    assert_eq!(archive.coefficient_writes, archive.field_elements());
    assert_eq!(blocks.group_elements(), capacity * (3 * levels + 1));
    let mut prefixes = Vec::new();
    let mut points = Vec::new();
    let mut root_checks = 0;
    for n in [capacity / 4, capacity / 2, capacity] {
        assert_eq!(
            asvc::commit(&public.pk, &natural_values(&blocks, &values, n)).commit,
            archive.roots[n]
        );
        root_checks += 1;
        for m in [1, n / 3, n - 1] {
            let work = archive.prefix(&blocks, m, n);
            let mut samples = Vec::new();
            for sample in 0..3 {
                let first = (seed as usize + m + n + sample) % 3;
                let order = [first, (first + 1) % 3, (first + 2) % 3];
                let mut times = [0_u128; 3];
                for method in order {
                    let start = Instant::now();
                    let proof = match method {
                        0 => black_box(&archive).prefix(black_box(&blocks), m, n).proof,
                        1 => prefix_fft(&public, &blocks, black_box(&values), m, n),
                        2 => prefix_fk(&public, &blocks, black_box(&values), m, n),
                        _ => unreachable!(),
                    };
                    times[method] = start.elapsed().as_nanos();
                    assert_eq!(black_box(proof), work.proof);
                }
                let start = Instant::now();
                assert!(prefix_check(&public, &blocks, &archive, m, n, work.proof));
                let equation_ns = start.elapsed().as_nanos();
                samples.push(json!({"order":order,"blocks_ns":times[0],"coefficient_fft_ns":times[1],"fk_rebuild_ns":times[2],"equation_ns":equation_ns,"all_match":true}));
            }
            prefixes.push(json!({"old_size":m,"new_size":n,"blocks":work.blocks,"pair_count":work.pair_count,"pair_coefficient_visits":work.pair_coefficient_visits,"msm_terms":work.msm_terms,"samples":samples}));
        }
        for i in [0, n / 2, n - 1] {
            let work = archive.point(&blocks, i, n);
            let mut samples = Vec::new();
            for sample in 0..3 {
                let first = (seed as usize + i + n + sample) % 2;
                let order = [first, 1 - first];
                let mut times = [0_u128; 2];
                for method in order {
                    let start = Instant::now();
                    let proof = if method == 0 {
                        black_box(&archive).point(black_box(&blocks), i, n).proof
                    } else {
                        point_direct(&public, &blocks, black_box(&values), i, n)
                    };
                    times[method] = start.elapsed().as_nanos();
                    assert_eq!(black_box(proof), work.proof);
                }
                let start = Instant::now();
                assert!(point_equation(
                    &public,
                    archive.roots[n],
                    blocks.permutation[i],
                    values[i],
                    &hsvc::HsvcProof { pi: work.proof }
                ));
                let equation_ns = start.elapsed().as_nanos();
                samples.push(json!({"order":order,"blocks_ns":times[0],"direct_ns":times[1],"equation_ns":equation_ns,"all_match":true}));
            }
            points.push(json!({"index":i,"version":n,"blocks":work.blocks,"pair_count":work.pair_count,"pair_coefficient_visits":work.pair_coefficient_visits,"msm_terms":work.msm_terms,"samples":samples}));
        }
    }
    let _ = black_box((&public, &blocks, &archive, &values));
    println!(
        "{}",
        json!({
            "schema":"ats-sparse-block-run-v1","capacity":capacity,"public_seed":seed,
            "fixture_setup_ns":fixture_setup_ns,"block_setup_ns":block_setup_ns,"appends":appends,
            "prefixes":prefixes,"points":points,"root_checks":root_checks,
            "payload":{
                "immutable_coefficient_field_elements":archive.field_elements(),
                "coefficient_encoding_bytes":32*archive.field_elements(),
                "root_encoding_bytes":48*archive.roots.len(),
                "block_public_g1_elements":blocks.group_elements(),
                "block_public_g1_encoding_bytes":48*blocks.group_elements(),
                "permuted_mask_g2_encoding_bytes":96*blocks.masks.len(),
                "retained_fixture_group_encoding_bytes":public.encoded_group_payload_bytes(),
                "input_field_encoding_bytes":32*values.len()
            },
            "scope":"Insecure public-seed fixture; arithmetic equations only. All completed blocks and roots retained. Fixed-capacity public bases charged separately. Query timings include fresh scalar preparation and MSM; no archived proof table. FK reference rebuilds every point per query. Coefficient FFT and point division references compute only the requested proof. No matched SOTA or production security claim."
        })
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quotient_schoolbook(public: &PublicSetup, new: &[Fr], selected: &[Fr]) -> Vec<Fr> {
        let f = public.domain.ifft(new);
        let h = public.domain.ifft(selected);
        let old_values: Vec<_> = new.iter().zip(selected).map(|(v, s)| *v * s).collect();
        let old = public.domain.ifft(&old_values);
        let n = public.n;
        let mut product = vec![Fr::zero(); 2 * n - 1];
        for (i, a) in f.iter().enumerate() {
            for (j, b) in h.iter().enumerate() {
                product[i + j] += *a * b;
            }
        }
        for (x, y) in product.iter_mut().zip(old) {
            *x -= y;
        }
        let mut q = vec![Fr::zero(); n - 1];
        for k in (n..product.len()).rev() {
            q[k - n] = product[k];
            let value = product[k];
            product[k - n] += value;
            product[k] = Fr::zero();
        }
        assert!(product.iter().all(Zero::is_zero));
        q
    }

    fn check_basis(public: &PublicSetup, blocks: &BlockSetup) -> usize {
        let n = blocks.n;
        let mut count = 0;
        for b in blocks.bases.iter().flatten() {
            let mut r = vec![Fr::zero(); n - b.size + 1];
            let mut power = Fr::one();
            for j in 0..n / b.size {
                r[n - b.size - j * b.size] = power;
                power *= b.a;
            }
            for (k, &basis) in b.r.iter().enumerate() {
                let mut p = vec![Fr::zero(); k];
                p.extend_from_slice(&r);
                assert_eq!(commit_quotient(public, &p), basis);
                count += 1;
            }
            if b.extent.is_empty() {
                continue;
            }
            let mut numerator: Vec<_> = r.iter().map(|v| *v * b.weight).collect();
            numerator[0] -= Fr::one();
            let mut e = vec![Fr::zero(); n - 2 * b.size + 1];
            for k in (b.size..numerator.len()).rev() {
                let v = numerator[k];
                e[k - b.size] = v;
                numerator[k - b.size] += v * b.a;
                numerator[k] = Fr::zero();
            }
            assert!(numerator.iter().all(Zero::is_zero));
            for (k, &basis) in b.extent.iter().enumerate() {
                let mut p = vec![Fr::zero(); k];
                p.extend_from_slice(&e);
                assert_eq!(commit_quotient(public, &p), basis);
                count += 1;
            }
        }
        count
    }

    fn check_history(public: &PublicSetup, blocks: &BlockSetup, values: &[Fr]) -> (usize, usize) {
        let mut archive = Archive::new(blocks.n);
        for &value in values {
            archive.append(public, blocks, value);
        }
        let mut prefixes = 0;
        let mut points = 0;
        for n in 0..=blocks.n {
            let new = natural_values(blocks, values, n);
            assert_eq!(asvc::commit(&public.pk, &new).commit, archive.roots[n]);
            for m in 0..=n {
                let q = quotient_schoolbook(public, &new, &mask_values(blocks, m));
                let proof = archive.prefix(blocks, m, n).proof;
                assert_eq!(proof, commit_quotient(public, &q));
                assert_eq!(proof, prefix_fft(public, blocks, values, m, n));
                assert!(prefix_check(public, blocks, &archive, m, n, proof));
                prefixes += 1;
            }
            for i in 0..n {
                let mut mask = vec![Fr::zero(); blocks.n];
                mask[blocks.permutation[i]] = Fr::one();
                let q = quotient_schoolbook(public, &new, &mask);
                let proof = archive.point(blocks, i, n).proof;
                assert_eq!(proof, commit_quotient(public, &q));
                assert_eq!(proof, point_direct(public, blocks, values, i, n));
                assert!(point_equation(
                    public,
                    archive.roots[n],
                    blocks.permutation[i],
                    values[i],
                    &hsvc::HsvcProof { pi: proof }
                ));
                points += 1;
            }
        }
        (prefixes, points)
    }

    #[test]
    fn all_small_histories_and_public_bases_match_coefficient_identities() {
        let public = PublicSetup::fixture(4, &mut StdRng::seed_from_u64(1699));
        let blocks = BlockSetup::new(&public);
        assert_eq!(check_basis(&public, &blocks), 28);
        let mut totals = (0, 0);
        for code in 0..16_u32 {
            let values: Vec<_> = (0..4).map(|i| Fr::from((code >> i) & 1)).collect();
            let counts = check_history(&public, &blocks, &values);
            totals.0 += counts.0;
            totals.1 += counts.1;
        }
        assert_eq!(totals, (240, 160));
        let public = PublicSetup::fixture(8, &mut StdRng::seed_from_u64(1698));
        let blocks = BlockSetup::new(&public);
        assert_eq!(check_basis(&public, &blocks), 80);
        let values: Vec<_> = (0..8)
            .map(|i| Fr::from(i + 2_u64).inverse().unwrap())
            .collect();
        assert_eq!(check_history(&public, &blocks, &values), (45, 36));
    }
}
