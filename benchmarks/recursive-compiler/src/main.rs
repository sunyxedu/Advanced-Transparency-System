//! Compiler feasibility measurements; not a PCD construction or log backend.
mod leaf;

use ark_crypto_primitives::snark::{constraints::SNARKGadget, BooleanInputVar};
use ark_ec::pairing::Pairing;
use ark_ff::{BigInteger, Field, PrimeField};
use ark_groth16::{
    constraints::{Groth16VerifierGadget, PreparedVerifyingKeyVar, ProofVar, VerifyingKeyVar},
    Groth16, Proof,
};
use ark_poly::{EvaluationDomain, GeneralEvaluationDomain};
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, eq::EqGadget, fields::fp::FpVar, pairing::PairingVar,
};
use ark_relations::r1cs::{
    ConstraintSynthesizer, ConstraintSystem, ConstraintSystemRef, OptimizationGoal, SynthesisError,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_snark::SNARK;
use rand::{rngs::StdRng, SeedableRng};
use serde_json::{json, Value};
use std::{hint::black_box, time::Instant};

type Base<E> = <<E as Pairing>::BaseField as Field>::BasePrimeField;

fn stats<F: PrimeField>(cs: &ConstraintSystemRef<F>) -> Value {
    let need = cs.num_constraints() + cs.num_instance_variables();
    let domain = GeneralEvaluationDomain::<F>::new(need);
    json!({
        "constraints": cs.num_constraints(), "instance_variables_including_one": cs.num_instance_variables(),
        "witness_variables": cs.num_witness_variables(), "qap_domain_requested": need,
        "qap_domain_size": domain.map(|d| d.size()),
        "qap_domain_kind": domain.map(|d| match d { GeneralEvaluationDomain::Radix2(_) => "radix2", GeneralEvaluationDomain::MixedRadix(_) => "mixed_radix" }),
        "field_bits": F::MODULUS_BIT_SIZE, "two_adicity": F::TWO_ADICITY,
        "small_subgroup_base": F::SMALL_SUBGROUP_BASE, "small_subgroup_power": F::SMALL_SUBGROUP_BASE_ADICITY,
    })
}

#[derive(Clone)]
struct Product<F: PrimeField> {
    a: F,
    b: F,
}
impl<F: PrimeField> ConstraintSynthesizer<F> for Product<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let a = FpVar::new_witness(cs.clone(), || Ok(self.a))?;
        let b = FpVar::new_witness(cs.clone(), || Ok(self.b))?;
        let product = FpVar::new_input(cs, || Ok(self.a * self.b))?;
        (a * b).enforce_equal(&product)
    }
}

fn verifier_screen<E: Pairing, P: PairingVar<E>>(name: &str, seed: u64) {
    // A public reproducible fixture seed is not deployment setup randomness.
    let mut rng = StdRng::seed_from_u64(seed);
    let bytes = leaf::native_hash::tagged(b"compiler-screen/input", &[&seed.to_be_bytes()]);
    assert!(E::ScalarField::MODULUS_BIT_SIZE > 256);
    let x = E::ScalarField::from_le_bytes_mod_order(&bytes);
    let product = Product {
        a: E::ScalarField::from(7),
        b: x / E::ScalarField::from(7),
    };
    let (pk, vk) = Groth16::<E>::circuit_specific_setup(product.clone(), &mut rng).unwrap();
    let proof = Groth16::<E>::prove(&pk, product, &mut rng).unwrap();
    let pvk = Groth16::<E>::process_vk(&vk).unwrap();
    assert!(Groth16::<E>::verify_with_processed_vk(&pvk, &[x], &proof).unwrap());
    assert!(
        !Groth16::<E>::verify_with_processed_vk(&pvk, &[x + E::ScalarField::ONE], &proof).unwrap()
    );
    let mut encoded = Vec::new();
    proof.serialize_compressed(&mut encoded).unwrap();
    let mut native = Vec::new();
    for _ in 0..3 {
        let start = Instant::now();
        let decoded = Proof::<E>::deserialize_compressed(encoded.as_slice()).unwrap();
        assert!(Groth16::<E>::verify_with_processed_vk(&pvk, &[x], &decoded).unwrap());
        native.push(start.elapsed().as_nanos());
    }
    for (witness_key, arity) in [(false, 1), (true, 1), (true, 2)] {
        let cs = ConstraintSystem::<Base<E>>::new_ref();
        cs.set_optimization_goal(OptimizationGoal::Constraints);
        let start = Instant::now();
        let prepared = if witness_key {
            VerifyingKeyVar::<E, P>::new_witness(cs.clone(), || Ok(vk.clone()))
                .unwrap()
                .prepare()
                .unwrap()
        } else {
            PreparedVerifyingKeyVar::<E, P>::new_constant(cs.clone(), pvk.clone()).unwrap()
        };
        for _ in 0..arity {
            let bits: Vec<_> = x
                .into_bigint()
                .to_bits_le()
                .into_iter()
                .take(256)
                .map(|b| Boolean::new_witness(cs.clone(), || Ok(b)).unwrap())
                .collect();
            let inputs = BooleanInputVar::<E::ScalarField, Base<E>>::new(vec![bits]);
            let proof_var =
                ProofVar::<E, P>::new_witness(cs.clone(), || Ok(proof.clone())).unwrap();
            Groth16VerifierGadget::<E, P>::verify_with_processed_vk(&prepared, &inputs, &proof_var)
                .unwrap()
                .enforce_equal(&Boolean::TRUE)
                .unwrap();
        }
        cs.finalize();
        let synthesis_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        assert!(cs.is_satisfied().unwrap());
        let satisfaction_ns = start.elapsed().as_nanos();
        println!(
            "{}",
            json!({"operation":"recursive_verifier_constraints", "curve":name,"seed":seed,
            "arity":arity,"witness_key":witness_key,"key_prepared_once":true,"input_bits_per_proof":256,
            "proof_and_key_subgroup_checks":"standard checked AllocVar; trusted prepared key constant in constant-key mode",
            "synthesis_ns":synthesis_ns,"satisfaction_check_ns":satisfaction_ns,"r1cs":stats(&cs),
            "native_decider_with_deserialization_ns":native,"proof_bytes":encoded.len(),
            "omitted":"key/message binding hashes, typed log relation, recursive proof generation and complete setup"})
        );
    }
}

fn leaf_screen<E: Pairing>(name: &str, seed: u64, prove: bool) {
    let leaf = leaf::Leaf::fixture(seed, seed * 257);
    let inputs = leaf.public_inputs::<E::ScalarField>();
    let cs = ConstraintSystem::<E::ScalarField>::new_ref();
    cs.set_optimization_goal(OptimizationGoal::Constraints);
    let start = Instant::now();
    leaf.clone().generate_constraints(cs.clone()).unwrap();
    cs.finalize();
    let synthesis_ns = start.elapsed().as_nanos();
    assert!(cs.is_satisfied().unwrap());
    assert_eq!(cs.borrow().unwrap().instance_assignment[1..], inputs);
    let r1cs = stats(&cs);
    drop(cs);
    let mut row = json!({"operation":"sha256_interval_leaf", "curve":name,"seed":seed,"r1cs":r1cs,
        "synthesis_ns":synthesis_ns,"public_inputs":inputs.len(),"record_digest_bytes":32,
        "proving_requested":prove,"complete_pcd":false});
    if prove && !row["r1cs"]["qap_domain_size"].is_null() {
        let mut rng = StdRng::seed_from_u64(seed);
        let start = Instant::now();
        let (pk, vk) = Groth16::<E>::circuit_specific_setup(leaf.clone(), &mut rng).unwrap();
        row["setup_ns"] = json!(start.elapsed().as_nanos());
        let pvk = Groth16::<E>::process_vk(&vk).unwrap();
        row["proving_key_compressed_bytes"] = json!(pk.compressed_size());
        row["verifying_key_compressed_bytes"] = json!(vk.compressed_size());
        let mut rounds = Vec::new();
        for round in 0..3 {
            let start = Instant::now();
            let proof = Groth16::<E>::prove(&pk, black_box(leaf.clone()), &mut rng).unwrap();
            let prove_ns = start.elapsed().as_nanos();
            let mut bytes = Vec::new();
            proof.serialize_compressed(&mut bytes).unwrap();
            let start = Instant::now();
            let decoded = Proof::<E>::deserialize_compressed(bytes.as_slice()).unwrap();
            assert!(Groth16::<E>::verify_with_processed_vk(&pvk, &inputs, &decoded).unwrap());
            let verify_ns = start.elapsed().as_nanos();
            rounds.push(json!({"round":round,"prove_ns":prove_ns,"verify_deserialize_ns":verify_ns,"proof_bytes":bytes.len()}));
        }
        row["rounds"] = json!(rounds);
    }
    println!("{row}");
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    let seed = args.get(2).map_or(1900, |s| s.parse().unwrap());
    match args.get(1).map(String::as_str).unwrap_or("constraints") {
        "constraints" => {
            verifier_screen::<ark_mnt4_753::MNT4_753, ark_mnt4_753::constraints::PairingVar>(
                "MNT4-753", seed,
            );
            verifier_screen::<ark_mnt6_753::MNT6_753, ark_mnt6_753::constraints::PairingVar>(
                "MNT6-753", seed,
            );
            leaf_screen::<ark_bls12_381::Bls12_381>("BLS12-381", seed, false);
            leaf_screen::<ark_mnt4_753::MNT4_753>("MNT4-753", seed, false);
            leaf_screen::<ark_mnt6_753::MNT6_753>("MNT6-753", seed, false);
        }
        "leaf-bls" => leaf_screen::<ark_bls12_381::Bls12_381>("BLS12-381", seed, true),
        "leaf-mnt4" => leaf_screen::<ark_mnt4_753::MNT4_753>("MNT4-753", seed, true),
        _ => panic!("expected constraints, leaf-bls or leaf-mnt4"),
    }
}
