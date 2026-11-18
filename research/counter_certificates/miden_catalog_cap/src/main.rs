use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use miden_core::advice::{AdviceInputs, AdviceStack};
use miden_core::chiplets::hasher;
use miden_core::Felt;
use miden_core_lib::CoreLibrary;
use miden_verifier::recursive::RecursiveVerifierInputs;
use miden_vm::serde::Deserializable;
use miden_vm::{
    DefaultHost, ExecutionClaim, ExecutionOptions, ExecutionProof, FastProcessor, HashFunction,
    KernelDescriptor, Program, Prover, StackInputs, StackOutputs, Verifier, Word,
};
use serde::Deserialize;
use serde_json::json;

mod chain;

const BASE_PROGRAM: &str = "64be46a61b3d391fb946a8580f2103a3ba64aed2db8c4d0b705e519dcacc3584";
const LIST_DOMAIN: u32 = 0x43415431;
const MAX_CLAIMS: usize = 64;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    size: u32,
    rows: u32,
    raw: String,
    catalog: String,
    // Only argument generation reads this local file. The digest operation needs no proof.
    proof: Option<PathBuf>,
}

impl Descriptor {
    fn fields(&self) -> Result<Vec<u32>> {
        if self.size == 0 || self.size > 65536 || self.rows > 255 * self.size {
            return Err("run dimensions outside base program profile".into());
        }
        let mut fields = vec![self.size, self.rows];
        for hex_digest in [&self.raw, &self.catalog] {
            let mut digest = [0u8; 32];
            hex::decode_to_slice(hex_digest, &mut digest)?;
            fields.extend(digest.as_chunks::<4>().0.iter().copied().map(u32::from_be_bytes));
        }
        Ok(fields)
    }
}

fn strings(fields: &[Felt]) -> Vec<String> {
    fields.iter().map(ToString::to_string).collect()
}

fn base_hash() -> Result<Word> {
    program_word(BASE_PROGRAM)
}

fn program_word(encoded: &str) -> Result<Word> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(encoded, &mut bytes)?;
    Ok(Word::try_from(bytes)?)
}

fn list_fields(descriptors: &[Descriptor]) -> Result<Vec<Felt>> {
    if descriptors.len() > MAX_CLAIMS {
        return Err("too many catalog claims".into());
    }
    let mut fields = vec![Felt::from(descriptors.len() as u32)];
    for d in descriptors {
        fields.extend(d.fields()?.into_iter().map(Felt::from));
    }
    Ok(fields)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|s| s == "chain-run" || s == "chain-prove") {
        return chain::run(&args);
    }
    if args == ["profile"] {
        println!("{}", json!({"base": strings(base_hash()?.as_elements()),
            "kernel": strings(KernelDescriptor::default().commitment().as_elements())}));
        return Ok(());
    }
    let [mode, manifest, rest @ ..] = args.as_slice() else {
        return Err("expected profile, digest MANIFEST, run MANIFEST MAST or prove MANIFEST MAST PROOF".into());
    };
    let manifest = Path::new(manifest);
    let descriptors: Vec<Descriptor> = serde_json::from_slice(&fs::read(manifest)?)?;
    let fields = list_fields(&descriptors)?;
    let digest = hasher::hash_elements_in_domain(&fields, Felt::from(LIST_DOMAIN));
    if mode == "digest" && rest.is_empty() {
        println!("{}", json!(strings(digest.as_elements())));
        return Ok(());
    }
    let (mast, save) = match (mode.as_str(), rest) {
        ("run", [mast]) => (mast, None),
        ("prove", [mast, proof]) => (mast, Some(proof)),
        _ => return Err("expected run MANIFEST MAST or prove MANIFEST MAST PROOF".into()),
    };
    let core = CoreLibrary::default();
    let mut advice = AdviceInputs::default();
    let mut tape = Vec::with_capacity(descriptors.len() * 18);
    for (d, encoded) in descriptors.iter().zip(fields[1..].chunks_exact(18)) {
        let claim = ExecutionClaim::new(
            base_hash()?, KernelDescriptor::default(),
            StackInputs::new(&encoded[..2])?, StackOutputs::new(&encoded[2..])?,
        );
        let path = d.proof.as_ref().ok_or("missing inner proof file")?;
        let path = manifest.parent().unwrap_or_else(|| Path::new(".")).join(path);
        add_child(&mut advice, &core, &path, &claim)?;
        tape.extend(d.fields()?.into_iter().map(u64::from));
    }
    let advice = advice.with_stack(AdviceStack::try_from_values(tape)?);
    let expected = StackOutputs::new(digest.as_elements())?;
    execute_checked(Path::new(mast), &core, advice, StackInputs::new(&fields[..1])?,
                    expected, save.map(Path::new), HashFunction::Blake3_256)?;
    println!("{}", json!(strings(digest.as_elements())));
    Ok(())
}

fn add_child(advice: &mut AdviceInputs, core: &CoreLibrary, path: &Path, claim: &ExecutionClaim) -> Result<()> {
    let proof = ExecutionProof::read_from_bytes(&fs::read(path)?)?;
    let package = RecursiveVerifierInputs::for_request(core.vm_recursive_verifier_root(), &proof, claim)?;
    let (inner, _) = package.into_parts();
    advice.extend(inner);
    Ok(())
}

fn execute_checked(mast: &Path, core: &CoreLibrary, advice: AdviceInputs, inputs: StackInputs,
                   expected: StackOutputs, save: Option<&Path>, hash_fn: HashFunction) -> Result<()> {
    let program = Program::read_from_bytes(&fs::read(mast)?)?;
    let processor = FastProcessor::new_with_options(inputs, advice, ExecutionOptions::default())?;
    let mut host = DefaultHost::default().with_library(core)?;
    if let Some(path) = save {
        let witness = processor.execute_for_proving_sync(&program, &mut host)?;
        let claim = witness.claim().clone();
        if claim.stack_outputs() != &expected {
            return Err("external claim does not match guest output".into());
        }
        let proof = Prover::new().with_hash_fn(hash_fn).prove_full(witness)?;
        let outcome = Verifier::new().with_min_conjectured_security_level_per_stark(96)
            .verify(&claim, &proof)?;
        if outcome.outstanding_precompile_root().is_some() {
            return Err("cap proof has an outstanding precompile".into());
        }
        fs::write(path, proof.to_bytes())?;
    } else if processor.execute_sync(&program, &mut host)?.stack != expected {
        return Err("external claim does not match guest output".into());
    }
    Ok(())
}
