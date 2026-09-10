//! Optimistic local cost screen, not an end-to-end coefficient log benchmark.
#[cfg(not(test))]
#[path = "support/belt.rs"]
mod belt;
#[path = "support/coefficient.rs"]
mod coefficient;

#[cfg(not(test))]
mod benchmark {
    use super::{belt::Belt, coefficient::Parameters};
    use ark_bls12_381::{Fr, G1Affine};
    use ark_ec::AffineRepr;
    use ark_ff::{PrimeField, Zero};
    use ark_serialize::CanonicalSerialize;
    use ats::{Result, log};
    use rand::{SeedableRng, rngs::StdRng};
    use serde_json::json;
    use sha2::{Digest, Sha512};
    use std::{hint::black_box, time::Instant};

    fn measure<T>(mut f: impl FnMut() -> Result<T>) -> Result<u128> {
        let start = Instant::now();
        for _ in 0..20 {
            black_box(f()?);
        }
        Ok(start.elapsed().as_nanos() / 20)
    }

    fn local(round: u64, q: usize) -> Result<()> {
        let start = Instant::now();
        // Distinct local bounds use distinct test secrets. A composed hierarchy
        // would instead use one global bound/hole. All these seeds are public.
        let setup_seed = (3101 + round) * 1024 + q as u64;
        let p = Parameters::insecure_test_setup(q, &mut StdRng::seed_from_u64(setup_seed))?;
        let generation_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        p.validate()?;
        let validation_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let vk = p.verifier(q)?;
        let verifier_derivation_ns = start.elapsed().as_nanos();
        let values: Vec<_> = (0..q)
            .map(|i| Fr::from_le_bytes_mod_order(&Sha512::digest((i as u64).to_be_bytes())))
            .collect();
        let start = Instant::now();
        let mut c = G1Affine::zero();
        for _ in 0..256 / q {
            c = G1Affine::zero();
            for (index, value) in values.iter().enumerate() {
                c = p.append_commitment(black_box(c), black_box(index), black_box(*value))?;
                let _ = black_box(c);
            }
        }
        let commitment_update_ns = start.elapsed().as_nanos() as f64 / 256.0;
        assert_eq!(c, p.commit(&values)?);
        let (g1, g2) = p.point_counts();
        let target_bytes =
            ark_ec::pairing::PairingOutput::<ark_bls12_381::Bls12_381>::zero().compressed_size();
        println!(
            "{}",
            json!({"operation":"local_summary","round":round,"q":q,"width":q,"setup_seed":setup_seed,
            "generation_ns":generation_ns,"validation_ns":validation_ns,"verifier_derivation_ns":verifier_derivation_ns,
            "validation_pairing_equations":3*q-2,"public_g1_points":g1,"public_g2_points":g2,
            "public_compressed_point_bytes":48*g1+96*g2,"direct_verifier_compressed_payload_bytes":96*g2+target_bytes,
            "commitment_update_ns":commitment_update_ns,"timed_commitment_updates":256,
            "historical_proof_cache":false,"record_hashing_timed":false,"full_log_backend":false,
            "production_setup":false,"sota_claim":false})
        );
        for n in [q, q / 2] {
            let cp = p.commit(&values[..n])?;
            let prove_ns = measure(|| p.open(black_box(&values[..n]), 0))?;
            let w = p.open(&values[..n], 0)?;
            let verify_ns =
                measure(|| vk.verify_opening(n, black_box(cp), 0, values[0], black_box(w)))?;
            println!(
                "{}",
                json!({"operation":"local_inclusion","round":round,"q":q,"size":n,"index":0,
                "prove_ns":prove_ns,"verify_ns":verify_ns,"proof_group_bytes":48})
            );
        }
        let historical = (q / 2).max(2);
        for (label, m, n) in [
            ("half_to_full", q / 2, q),
            ("single_append", historical - 1, historical),
        ] {
            let (a, b) = (p.commit(&values[..m])?, p.commit(&values[..n])?);
            let prove_ns = measure(|| p.prefix_quotient(black_box(&values[..n]), black_box(m)))?;
            let proof = p.prefix_quotient(&values[..n], m)?;
            let verify_ns =
                measure(|| vk.verify_prefix(m, n, black_box(a), black_box(b), black_box(proof)))?;
            println!(
                "{}",
                json!({"operation":"local_prefix","round":round,"q":q,"label":label,"old":m,"new":n,
                "prove_ns":prove_ns,"verify_ns":verify_ns,"proof_group_bytes":if proof.is_some(){48}else{0}})
            );
        }
        Ok(())
    }

    fn reference(round: u64, use_belt: bool) -> Result<()> {
        let n = 65536u64;
        if use_belt {
            let mut tree = Belt::default();
            let start = Instant::now();
            for i in 0..n {
                tree.append(black_box(&i.to_be_bytes()))?;
                black_box(tree.root());
            }
            let elapsed = start.elapsed();
            println!(
                "{}",
                json!({"operation":"hash_append_reference","round":round,"n":n,"scheme":"belt_reference",
                "append_with_root_ns":elapsed.as_nanos() as f64/n as f64,"archive_hashes":tree.archived_hashes(),
                "archive_allocated_bytes":tree.archive_allocated_bytes(),"manager_allocated_bytes":tree.manager_allocated_bytes(),
                "internal_hashes":tree.internal_hashes(),"max_append_hashes":tree.max_append_hashes(),
                "peak_count":tree.peak_count(),"range_count":tree.range_count(),"stored_size":tree.len()})
            );
        } else {
            let mut tree = log::Log::new();
            let start = Instant::now();
            for i in 0..n {
                tree.append(black_box(&i.to_be_bytes()))?;
                black_box(tree.checkpoint());
            }
            let elapsed = start.elapsed();
            println!(
                "{}",
                json!({"operation":"hash_append_reference","round":round,"n":n,"scheme":"cached_rfc_hash_tree",
                "append_with_root_ns":elapsed.as_nanos() as f64/n as f64,"archive_hashes":tree.stored_hashes()})
            );
        }
        Ok(())
    }

    pub fn run() -> Result<()> {
        for round in 0..3 {
            if round % 2 == 1 {
                reference(round, false)?;
                reference(round, true)?;
            }
            let sizes = if round % 2 == 0 {
                [2, 4, 16, 64, 256]
            } else {
                [256, 64, 16, 4, 2]
            };
            for q in sizes {
                local(round, q)?;
            }
            if round % 2 == 0 {
                reference(round, true)?;
                reference(round, false)?;
            }
        }
        Ok(())
    }
}

#[cfg(not(test))]
fn main() -> ats::Result<()> {
    benchmark::run()
}
