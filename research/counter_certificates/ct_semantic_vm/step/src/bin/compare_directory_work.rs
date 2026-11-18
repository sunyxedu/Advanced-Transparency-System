#![no_main]
// Conditional diagnostic. The caller replays the pinned mapper on the public
// corpus. The journal exposes its entire source assumption; no receipt from
// this image is a source-chain proof.
use risc0_zkvm::guest::env;
use std::io::Read;
risc0_zkvm::guest::entry!(main);

fn main() {
    let mut input = env::stdin();
    let mut mode = [0; 1];
    input.read_exact(&mut mode).unwrap();
    let mut source = [0; 144];
    let journal = match mode[0] {
        0 => ct_semantic_step::transition(input, |s| source = *s),
        1 => ct_semantic_step::balance::transition(input, |s| source = *s),
        _ => panic!("unknown work comparison"),
    };
    env::commit_slice(b"DIRWORK1");
    env::commit_slice(&source);
    env::commit_slice(&journal);
}
