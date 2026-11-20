#![no_main]

use ct_semantic_step::balance::checkpoint::view::Stream;
use risc0_zkvm::guest::env;
use std::io::Read;

risc0_zkvm::guest::entry!(main);

#[no_mangle]
pub static mut LOG_FRAME_ACTIVE:u32=0;

fn word(input:&mut impl Read)->u32 {
    let mut bytes=[0;4];
    input.read_exact(&mut bytes).unwrap();
    u32::from_be_bytes(bytes)
}

fn main() {
    let mut input=env::stdin();
    let mut stream=Stream::new();
    let mut frame=Vec::new();
    loop {
        let length=word(&mut input) as usize;
        let padding=word(&mut input);
        frame.resize(length,0);
        input.read_exact(&mut frame).unwrap();
        unsafe {std::ptr::write_volatile(&raw mut LOG_FRAME_ACTIVE,stream.epochs.checked_add(1).unwrap());}
        stream.advance(&frame);
        for i in 0..padding {std::hint::black_box(i);}
        unsafe {std::ptr::write_volatile(&raw mut LOG_FRAME_ACTIVE,0);}
        let mut choice=[0];
        input.read_exact(&mut choice).unwrap();
        match choice[0] {
            0=>{env::commit_slice(&stream.certificate());return;}
            1=>(),
            _=>panic!("invalid publication decision"),
        }
    }
}
