#![no_main]
#[path = "../../class_sha.rs"]
mod class_sha;
#[allow(dead_code)]
#[path = "../../../../step/src/bin/monotone_graph/wire.rs"]
mod raw_input;
#[path = "../../../../fused_frequency/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[path = "../../../../fused_frequency/mod.rs"]
mod fused;
pub use fused::{read, valid};
const POLICY: wire::Hash = include!("../../../../policy_id.rs");

unsafe extern "C" {
    fn ct_mapper_start();
    fn ct_mapper_record(data: *const u8, n: u32, out: *mut *const u8) -> u32;
}
#[no_mangle]
pub extern "C" fn ct_mapping_abort(code: u32) -> ! {
    panic!("mapper stopped with code {code}");
}
#[no_mangle]
pub extern "C" fn __assert_func(_: *const u8, _: i32, _: *const u8, _: *const u8) -> ! {
    panic!("translated WASM assertion");
}
struct Policy;
impl fused::Mapper for Policy {
    fn configure(&mut self, _: &mut &[u8]) -> wire::Hash {
        POLICY
    }
    fn emit(&mut self, raw: &[u8], f: &mut dyn FnMut(&[u8])) {
        let mut ptr = std::ptr::null();
        let n = unsafe { ct_mapper_record(raw.as_ptr(), raw.len().try_into().unwrap(), &mut ptr) }
            as usize;
        assert!(!ptr.is_null() && (8..=4 * 1024 * 1024).contains(&n));
        let mut packet = unsafe { std::slice::from_raw_parts(ptr, n) };
        assert_eq!(u32::from_le_bytes(read(&mut packet)), 1);
        let count = u32::from_le_bytes(read(&mut packet)) as usize;
        assert!(count <= packet.len() / 5);
        for _ in 0..count {
            let len = u32::from_le_bytes(read(&mut packet)) as usize;
            let (name, rest) = packet.split_at(len);
            assert!(valid(name));
            f(name);
            packet = rest;
        }
        assert!(packet.is_empty());
    }
}
risc0_zkvm::guest::entry!(main);
fn main() {
    unsafe { ct_mapper_start() };
    fused::run(Policy);
}
