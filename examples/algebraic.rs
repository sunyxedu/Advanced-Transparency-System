use ats::algebraic::{Parameters, Vector};
use rand::rngs::OsRng;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let parameters = Parameters::insecure_test_setup(64, &mut OsRng)?;
    let verifier = parameters.verifier_key();
    let mut vector = Vector::new(&parameters);
    vector.append(b"alice/key-v1")?;
    vector.append(b"bob/key-v1")?;
    let proof = vector.prove_value(0)?;
    verifier.verify_value(&vector.commitment(), 0, b"alice/key-v1", &proof)?;
    println!(
        "Verified one KZG evaluation; proof: {} bytes.",
        proof.to_bytes().len()
    );
    println!("Mathematical lab only: no append-only or dictionary-completeness proof.");
    Ok(())
}
