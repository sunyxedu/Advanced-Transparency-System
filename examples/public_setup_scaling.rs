//! Separate public-power generation, deterministic validation, and table derivation.
use ats::algebraic::{prefix::PrefixParameters, setup::PublicPowers};
use rand::{SeedableRng, rngs::StdRng};
use serde_json::json;
use std::time::Instant;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    for width in [4, 16, 64, 256] {
        let mut rng = StdRng::seed_from_u64(1301);
        let started = Instant::now();
        let primary = PublicPowers::insecure_test_setup(width, &mut rng)?;
        let authentication = PublicPowers::insecure_test_setup(width, &mut rng)?;
        let insecure_generation_ns = started.elapsed().as_nanos();
        let started = Instant::now();
        let primary =
            PublicPowers::from_points(primary.g1_powers().to_vec(), primary.g2_powers().to_vec())?;
        let authentication = PublicPowers::from_points(
            authentication.g1_powers().to_vec(),
            authentication.g2_powers().to_vec(),
        )?;
        let validation_ns = started.elapsed().as_nanos();
        let started = Instant::now();
        let parameters = PrefixParameters::from_public_powers(width, &primary, &authentication)?;
        let derivation_ns = started.elapsed().as_nanos();
        println!(
            "{}",
            json!({"width":width, "insecure_generation_ns":insecure_generation_ns,
                "validation_ns":validation_ns, "public_derivation_ns":derivation_ns,
                "input_g1_points":2*(width+1), "input_g2_points":2*(width+1),
                "input_compressed_point_bytes":2*(width+1)*(48+96),
                "derived_quotient_g1_points":parameters.quotient_table_points(),
                "deterministic_relation_checks":2*(2*width-1),
                "production_setup":false, "sota_claim":false})
        );
    }
    Ok(())
}
