use std::fs;
use std::path::{Path, PathBuf};

use miden_core::advice::{AdviceInputs, AdviceStack};
use miden_core::Felt;
use miden_core_lib::CoreLibrary;
use miden_vm::{ExecutionClaim, HashFunction, KernelDescriptor, StackInputs, StackOutputs};
use serde::Deserialize;

use super::{add_child, execute_checked, program_word, Result};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Interval {
    start: u32,
    end: u32,
    before: String,
    after: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    claim: Interval,
    proof: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Chain {
    child_program: String,
    claim: Interval,
    children: Vec<Child>,
}

fn sha_words(digest: &str) -> Result<[u32; 8]> {
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(digest, &mut bytes)?;
    let words: &[[u8; 4]; 8] = bytes.as_chunks::<4>().0.try_into()?;
    Ok(words.map(u32::from_be_bytes))
}

impl Interval {
    fn inputs(&self) -> Result<StackInputs> {
        if self.start >= self.end || self.end > 65536 {
            return Err("invalid source interval".into());
        }
        let mut inputs = vec![Felt::from(self.start), Felt::from(self.end)];
        inputs.extend(sha_words(&self.before)?.map(Felt::from));
        Ok(StackInputs::new(&inputs)?)
    }

    fn outputs(&self) -> Result<StackOutputs> {
        Ok(StackOutputs::new(&sha_words(&self.after)?.map(Felt::from))?)
    }
}

pub(super) fn run(args: &[String]) -> Result<()> {
    let (manifest, mast, save, hasher) = match args {
        [mode, manifest, mast] if mode == "chain-run" => (manifest, mast, None, HashFunction::Poseidon2),
        [mode, manifest, mast, proof, hash] if mode == "chain-prove" => {
            let hasher = match hash.as_str() {
                "poseidon2" => HashFunction::Poseidon2,
                "blake3-256" => HashFunction::Blake3_256,
                _ => return Err("unsupported chain transcript hash".into()),
            };
            (manifest, mast, Some(Path::new(proof)), hasher)
        }
        _ => return Err("expected chain-run MANIFEST MAST or chain-prove MANIFEST MAST PROOF HASH".into()),
    };
    let manifest = Path::new(manifest);
    let chain: Chain = serde_json::from_slice(&fs::read(manifest)?)?;
    let inputs = chain.claim.inputs()?;
    let expected = chain.claim.outputs()?;
    if chain.children.is_empty() || chain.children.len() > (chain.claim.end-chain.claim.start) as usize {
        return Err("child count outside nonempty parent width".into());
    }
    let core = CoreLibrary::default();
    let child_program = program_word(&chain.child_program)?;
    let mut advice = AdviceInputs::default();
    let mut tape = vec![chain.children.len() as u64];
    let directory = manifest.parent().unwrap_or_else(|| Path::new("."));
    for child in &chain.children {
        // The guest independently reconstructs the adjacent endpoint claims
        // and checks them under the child MAST pinned inside its own code.
        let claim = ExecutionClaim::new(child_program, KernelDescriptor::default(),
                                        child.claim.inputs()?, child.claim.outputs()?);
        add_child(&mut advice, &core, &directory.join(&child.proof), &claim)?;
        tape.push(u64::from(child.claim.end));
        tape.extend(sha_words(&child.claim.after)?.map(u64::from));
    }
    let advice = advice.with_stack(AdviceStack::try_from_values(tape)?);
    execute_checked(Path::new(mast), &core, advice, inputs, expected, save, hasher)
}
