#![no_main]
use wasmi::{CompilationMode, Config, Engine, Linker, Memory, Module, Store, TypedFunc};
#[path = "../../../../guest/src/class_sha.rs"]
mod class_sha;
#[allow(dead_code)]
#[path = "../../../../step/src/bin/monotone_graph/wire.rs"]
mod raw_input;
#[path = "../../wasi.rs"]
mod wasi;
#[path = "../../../../fused_frequency/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[path = "../../../../fused_frequency/mod.rs"]
mod fused;
pub use fused::{read, valid};

struct Instance {
    id: wire::Hash,
    store: Store<wasi::Host>,
    memory: Memory,
    input: u32,
    map: TypedFunc<(i32, i32), i64>,
}
#[derive(Default)]
struct Policy(Option<Instance>);
impl fused::Mapper for Policy {
    fn configure(&mut self, frame: &mut &[u8]) -> wire::Hash {
        let live = self.0.get_or_insert_with(|| {
            let n = u32::from_be_bytes(read(frame)) as usize;
            assert!((1..=64 * 1024 * 1024).contains(&n));
            let (wasm, rest) = frame.split_at(n);
            *frame = rest;
            let mut cfg = Config::default();
            cfg.compilation_mode(CompilationMode::LazyTranslation);
            let engine = Engine::new(&cfg);
            let module = Module::new(&engine, wasm).unwrap();
            let mut store = Store::new(&engine, wasi::Host::new());
            store.limiter(|s| &mut s.limits);
            let mut linker = Linker::new(&engine);
            wasi::link(&mut linker).unwrap();
            let vm = linker
                .instantiate(&mut store, &module)
                .unwrap()
                .start(&mut store)
                .unwrap();
            if vm.get_export(&store, "_initialize").is_some() {
                vm.get_typed_func::<(), ()>(&store, "_initialize")
                    .unwrap()
                    .call(&mut store, ())
                    .unwrap();
            }
            let memory = vm.get_memory(&store, "memory").unwrap();
            let input = vm
                .get_typed_func::<(), i32>(&store, "input_buffer")
                .unwrap()
                .call(&mut store, ())
                .unwrap() as u32;
            assert!(
                input != 0
                    && (input as usize)
                        .checked_add(4 * 1024 * 1024)
                        .is_some_and(|p| p <= memory.data(&store).len())
            );
            let map = vm
                .get_typed_func::<(i32, i32), i64>(&store, "map_bundle")
                .unwrap();
            Instance {
                id: wire::hash(wasm),
                store,
                memory,
                input,
                map,
            }
        });
        live.id
    }
    fn emit(&mut self, raw: &[u8], f: &mut dyn FnMut(&[u8])) {
        let j = self.0.as_mut().unwrap();
        let n = 12 + raw.len();
        let at = j.input as usize;
        let input = &mut j.memory.data_mut(&mut j.store)[at..at + n];
        input[..4].copy_from_slice(&1u32.to_le_bytes());
        input[4..8].fill(0);
        input[8..12].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        input[12..].copy_from_slice(raw);
        let result = j
            .map
            .call(&mut j.store, (j.input as i32, n as i32))
            .unwrap() as u64;
        let len = result as u32 as usize;
        let ptr = (result >> 32) as usize;
        assert!(ptr != 0 && (8..=4 * 1024 * 1024).contains(&len));
        let mut packet = &j.memory.data(&j.store)[ptr..ptr.checked_add(len).unwrap()];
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
    fused::run(Policy::default());
}
