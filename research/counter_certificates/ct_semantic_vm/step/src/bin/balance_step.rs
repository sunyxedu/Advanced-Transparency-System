#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let journal = ct_semantic_step::balance::transition(env::stdin(), |source| {
        env::verify(ct_semantic_step::source_id(), &source[..]).unwrap();
    });
    env::commit_slice(&journal);
}
