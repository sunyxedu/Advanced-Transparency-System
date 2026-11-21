//! Run one guest directory predicate using the exact independently recomputed source manifest.
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut source = [0; 124];
    input.read_exact(&mut source)?;
    let journal = ct_semantic_step::balance::checkpoint::transition(input, |claim| {
        assert_eq!(claim, &source, "different source manifest");
    });
    io::stdout().lock().write_all(&journal)
}
