#![no_main]
#[path="../checkpoint_chain.rs"] mod records;
risc0_zkvm::guest::entry!(main);
fn main() { records::run(false); }
