use ats::algebraic::{Parameters, Vector};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use std::{hint::black_box, time::Instant};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for capacity in [64, 256, 1_024] {
        // Public deterministic seeds make these parameters unsuitable for real use.
        let start = Instant::now();
        let parameters = Parameters::insecure_test_setup(capacity, &mut StdRng::seed_from_u64(42))?;
        let setup_ns = start.elapsed().as_nanos();
        let mut vector = Vector::new(&parameters);
        let start = Instant::now();
        for i in 0..capacity {
            vector.append(black_box(&(i as u64).to_be_bytes()))?;
        }
        let append_ns = start.elapsed().as_nanos() as f64 / capacity as f64;
        let commitment = vector.commitment();
        let vk = parameters.verifier_key();
        let index = capacity / 3;
        let value = (index as u64).to_be_bytes();
        let start = Instant::now();
        let proof = vector.prove_value(index)?;
        let prove_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        for _ in 0..10 {
            vk.verify_value(black_box(&commitment), index, &value, black_box(&proof))?;
        }
        let verify_ns = start.elapsed().as_nanos() / 10;
        println!(
            "{}",
            json!({"backend":"kzg_evaluation_only","capacity":capacity,"setup_ns":setup_ns,"append_ns":append_ns,"prove_ns":prove_ns,"verify_ns":verify_ns,"proof_bytes":proof.to_bytes().len(),"public_g1_points":2*capacity,"has_append_only_proof":false})
        );
    }
    Ok(())
}
