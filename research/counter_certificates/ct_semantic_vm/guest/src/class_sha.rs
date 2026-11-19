//! SHA-256 with caller-local digest and padding storage under the pinned RV32 SHA accelerator.

use risc0_zkvm::sha::{Digest, SHA256_INIT};
use risc0_zkvm_platform::syscall::sys_sha_buffer;

pub type Hash = [u8; 32];

#[repr(align(4))]
struct Aligned([u8; 128]);

fn compress(state: &mut [u32; 8], blocks: &[u8]) {
    assert_eq!(blocks.len() % 64, 0);
    assert_eq!(blocks.as_ptr().align_offset(4), 0);
    let ptr = state as *mut [u32; 8];
    // The pinned syscall permits in-place state updates. The slice contains whole aligned blocks.
    unsafe { sys_sha_buffer(ptr, ptr.cast_const(), blocks.as_ptr(), (blocks.len()/64).try_into().unwrap()) }
}

pub fn hash(bytes: &[u8]) -> Hash {
    let mut state: [u32; 8] = SHA256_INIT.into();
    let mut buffer = Aligned([0; 128]);
    let (full,tail) = bytes.split_at(bytes.len()/64*64);
    if !full.is_empty() {
        if full.as_ptr().align_offset(4)==0 {
            compress(&mut state,full);
        } else {
            for block in full.chunks_exact(64) {
                buffer.0[..64].copy_from_slice(block);
                compress(&mut state,&buffer.0[..64]);
            }
            buffer.0[..64].fill(0);
        }
    }
    buffer.0[..tail.len()].copy_from_slice(tail);
    buffer.0[tail.len()]=0x80;
    let end=if tail.len()<56 {64} else {128};
    buffer.0[end-8..end].copy_from_slice(&(u64::try_from(bytes.len()).unwrap()*8).to_be_bytes());
    compress(&mut state,&buffer.0[..end]);
    Digest::from(state).as_bytes().try_into().unwrap()
}
