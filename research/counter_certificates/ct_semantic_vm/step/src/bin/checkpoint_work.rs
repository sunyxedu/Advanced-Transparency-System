#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut assumption = [0u8;124];
    let out = ct_semantic_step::balance::checkpoint::transition(env::stdin(), |s| assumption = *s);
    env::commit_slice(b"CPWORK01");
    env::commit_slice(&assumption);
    env::commit_slice(&out);
}
