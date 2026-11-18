#![no_main]
use risc0_zkvm::guest::env;
risc0_zkvm::guest::entry!(main);
fn main() {
    let id = ct_semantic_step::image_id(
        option_env!("POSITION_JUMP_ID").expect("missing trusted positional image"),
    );
    let statement = ct_semantic_step::position::position_read(env::stdin(), |claim| {
        env::verify(id, claim).unwrap()
    });
    env::commit_slice(&statement);
}
