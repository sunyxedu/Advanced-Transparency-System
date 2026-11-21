use super::{ct_mapper_start, mapped, MAPPER};
use risc0_zkvm::guest::env;
use std::io::Read;

#[path = "../../source_frame.rs"]
mod source;

pub fn run() {
    #[cfg(feature = "stream-checkpoint")]
    let mut next = 0u64;
    unsafe { ct_mapper_start() }
    loop {
        let mut input = env::stdin();
        let mut start = [0; 8];
        input.read_exact(&mut start).unwrap();
        let base = u64::from_be_bytes(start);
        let (count, tree_catalogue) = source::count_and_catalogue(&mut input);
        #[cfg(feature = "stream-checkpoint")]
        {
            assert_eq!(base, next);
            next = base.checked_add(u64::from(count)).unwrap();
        }
        env::commit_slice(&source::frame(&mut input, MAPPER, base, count, tree_catalogue, mapped));
        #[cfg(feature = "stream-checkpoint")]
        env::pause(0);
        #[cfg(not(feature = "stream-checkpoint"))]
        break;
    }
}
