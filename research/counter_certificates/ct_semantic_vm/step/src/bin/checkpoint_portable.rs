#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut source = [0; 124];
    let journal = ct_semantic_step::balance::checkpoint::ordered_source_transition(env::stdin(), |s| source = *s);
    env::commit_slice(b"CPWORK01");
    env::commit_slice(&source);
    env::commit_slice(&journal);
}
