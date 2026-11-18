// Public replay of an epoch given an independently authenticated chunk journal.
use std::{env, fs, io::{self, Read, Write}};
fn main() {
    let path=env::args().nth(1).expect("expected an authenticated local chunk journal");
    let chunk=fs::read(path).unwrap();
    let mut bytes=Vec::new();
    io::stdin().read_to_end(&mut bytes).unwrap();
    let journal=ct_semantic_step::transition(&bytes[..],|s| assert_eq!(&s[..],chunk.as_slice()));
    io::stdout().write_all(&journal).unwrap();
}
