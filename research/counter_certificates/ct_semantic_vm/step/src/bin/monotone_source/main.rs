#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/cells.rs"]
mod cells;
#[path = "../../../../checkpoint_pause.rs"]
mod claims;
#[path = "../../../../checkpoint_hash.rs"]
mod original;
#[allow(dead_code)]
#[path = "../monotone_graph/source.rs"]
mod source;
#[path = "../monotone_graph/wire.rs"]
mod wire;

#[path = "../monotone_graph/source_interval.rs"]
mod interval;

use risc0_zkvm::guest::env;
use std::io::Read;
use wire::{h, Input};
pub mod index {
    pub use super::wire::{hash, Hash};
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    env::commit_slice(&interval::verify(&data));
}
