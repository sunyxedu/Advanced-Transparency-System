#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);
fn main() {
    env::commit_slice(&ct_semantic_step::position::verify_static_path(env::stdin()));
}
