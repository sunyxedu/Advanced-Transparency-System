//! Fixed-width leaf relation from the executable historical interval model.
use ark_crypto_primitives::crh::sha256::constraints::Sha256Gadget;
use ark_ff::PrimeField;
use ark_r1cs_std::{
    alloc::AllocVar, boolean::Boolean, convert::ToBitsGadget, eq::EqGadget, fields::fp::FpVar,
    uint8::UInt8,
};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};

#[allow(dead_code)]
#[path = "../../../src/hash.rs"]
pub mod native_hash;

#[derive(Clone)]
pub struct Leaf {
    pub context: [u8; 32],
    pub start: u64,
    pub end: u64,
    pub before: [u8; 32],
    pub after: [u8; 32],
    pub value: [u8; 32],
}

impl Leaf {
    pub fn fixture(seed: u64, start: u64) -> Self {
        let context = native_hash::tagged(b"compiler-screen/context", &[&seed.to_be_bytes()]);
        let before = native_hash::tagged(b"compiler-screen/before", &[&seed.to_be_bytes()]);
        let value = native_hash::tagged(b"recursive-history-model/record", &[&seed.to_be_bytes()]);
        let after = native_hash::tagged(
            b"recursive-history-model/step",
            &[&context, &start.to_be_bytes(), &before, &value],
        );
        Self {
            context,
            start,
            end: start.checked_add(1).unwrap(),
            before,
            after,
            value,
        }
    }

    pub fn public_inputs<F: PrimeField>(&self) -> Vec<F> {
        let mut result = Vec::new();
        for bytes in [
            self.context.as_slice(),
            &self.start.to_be_bytes(),
            &self.end.to_be_bytes(),
            self.before.as_slice(),
            self.after.as_slice(),
        ] {
            result.extend(bytes.chunks(16).map(F::from_le_bytes_mod_order));
        }
        result
    }
}

fn public_bytes<F: PrimeField>(
    cs: ConstraintSystemRef<F>,
    bytes: &[u8],
) -> Result<Vec<UInt8<F>>, SynthesisError> {
    let variables = UInt8::new_witness_vec(cs.clone(), bytes)?;
    for (chunk, native) in variables.chunks(16).zip(bytes.chunks(16)) {
        let input = FpVar::new_input(cs.clone(), || Ok(F::from_le_bytes_mod_order(native)))?;
        Boolean::le_bits_to_fp(&chunk.to_bits_le()?)?.enforce_equal(&input)?;
    }
    Ok(variables)
}

pub fn tagged_bytes<F: PrimeField>(tag: &[u8], parts: &[&[UInt8<F>]]) -> Vec<UInt8<F>> {
    let mut bytes = UInt8::constant_vec(b"ATS/v2\0");
    bytes.extend(UInt8::constant_vec(&(tag.len() as u64).to_be_bytes()));
    bytes.extend(UInt8::constant_vec(tag));
    for part in parts {
        bytes.extend(UInt8::constant_vec(&(part.len() as u64).to_be_bytes()));
        bytes.extend_from_slice(part);
    }
    bytes
}

impl<F: PrimeField> ConstraintSynthesizer<F> for Leaf {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        // All packed chunks have at most 128 bits, strictly below these fields.
        assert!(F::MODULUS_BIT_SIZE > 128);
        let context = public_bytes(cs.clone(), &self.context)?;
        let start = public_bytes(cs.clone(), &self.start.to_be_bytes())?;
        let end = public_bytes(cs.clone(), &self.end.to_be_bytes())?;
        let before = public_bytes(cs.clone(), &self.before)?;
        let after = public_bytes(cs.clone(), &self.after)?;
        let value = UInt8::new_witness_vec(cs, &self.value)?;
        let start_le: Vec<_> = start.iter().rev().cloned().collect();
        let end_le: Vec<_> = end.iter().rev().cloned().collect();
        let a = Boolean::le_bits_to_fp(&start_le.to_bits_le()?)?;
        let b = Boolean::le_bits_to_fp(&end_le.to_bits_le()?)?;
        (a + F::ONE).enforce_equal(&b)?;
        let bytes = tagged_bytes(
            b"recursive-history-model/step",
            &[&context, &start, &before, &value],
        );
        Sha256Gadget::digest(&bytes)?.0.enforce_equal(&after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bls12_381::Fr;
    use ark_relations::r1cs::ConstraintSystem;

    fn satisfied(leaf: Leaf) -> bool {
        let cs = ConstraintSystem::<Fr>::new_ref();
        leaf.generate_constraints(cs.clone()).unwrap();
        cs.is_satisfied().unwrap()
    }

    #[test]
    fn native_relation_and_integer_boundaries() {
        for i in [0, 255, 256, 1 << 32, u64::MAX - 1] {
            let leaf = Leaf::fixture(1900, i);
            assert!(satisfied(leaf.clone()));
            let mut wrong = leaf.clone();
            wrong.end = i;
            assert!(!satisfied(wrong));
        }
        let mut wrong = Leaf::fixture(1901, 3);
        wrong.after[17] ^= 1;
        assert!(!satisfied(wrong));
        let mut overflow = Leaf::fixture(1902, 0);
        overflow.start = u64::MAX;
        overflow.end = 0;
        assert!(!satisfied(overflow));
    }
}
