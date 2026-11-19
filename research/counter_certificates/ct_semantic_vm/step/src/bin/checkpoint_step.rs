#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);

fn main() {
    let out = ct_semantic_step::balance::checkpoint::transition(env::stdin(), |statement| {
        env::verify(ct_semantic_step::source_id(), &statement[..]).unwrap();
    });
    env::commit_slice(&out);
}
