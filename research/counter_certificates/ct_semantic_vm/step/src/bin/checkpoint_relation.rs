//! Run one guest directory predicate using the exact independently recomputed source manifest.
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut source = [0; 124];
    input.read_exact(&mut source)?;
    let check = |claim: &[u8; 124]| {
        assert_eq!(claim, &source, "different source manifest");
    };
    let mut args = std::env::args().skip(1);
    let journal = match args.next().as_deref() {
        None => ct_semantic_step::balance::checkpoint::transition(input, check),
        Some("--ordered-source") if args.next().is_none() =>
            ct_semantic_step::balance::checkpoint::ordered_source_transition(input, check),
        Some("--bulk-source") if args.next().is_none() =>
            ct_semantic_step::balance::checkpoint::bulk_source_transition(input, check),
        _ => return Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown directory profile")),
    };
    io::stdout().lock().write_all(&journal)
}
