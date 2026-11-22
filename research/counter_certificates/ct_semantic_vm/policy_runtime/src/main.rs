#![cfg_attr(target_os = "zkvm", no_main)]
use std::io::Read;
use wasmi::{CompilationMode, Config, Engine, Linker, Memory, Module, Store, TypedFunc};

#[allow(dead_code)]
#[path = "../../guest/src/index.rs"]
mod index;
#[path = "../../source_frame.rs"]
mod source;
mod wasi;

struct Policy {
    id: index::Hash,
    store: Store<wasi::Host>,
    memory: Memory,
    input: u32,
    map: TypedFunc<(i32,i32),i64>,
}

impl Policy {
    fn load(bytes: &[u8]) -> Self {
        let id = index::hash(bytes);
        let mut cfg = Config::default();
        cfg.compilation_mode(CompilationMode::LazyTranslation);
        let engine = Engine::new(&cfg);
        let module = Module::new(&engine,bytes).expect("invalid WASM policy");
        let mut store = Store::new(&engine,wasi::Host::new());
        store.limiter(|h| &mut h.limits);
        let mut linker = Linker::new(&engine);
        wasi::link(&mut linker).unwrap();
        let instance = linker.instantiate(&mut store,&module).unwrap().start(&mut store).unwrap();
        if instance.get_export(&store,"_initialize").is_some() {
            instance.get_typed_func::<(),()>(&store,"_initialize").unwrap().call(&mut store,()).unwrap();
        }
        let memory = instance.get_memory(&store,"memory").expect("missing WASM memory");
        let input = instance.get_typed_func::<(),i32>(&store,"input_buffer").unwrap().call(&mut store,()).unwrap() as u32;
        assert!(input != 0 && (input as usize).checked_add(source::SLAB).is_some_and(|n| n <= memory.data(&store).len()));
        let map = instance.get_typed_func::<(i32,i32),i64>(&store,"map_bundle").unwrap();
        Self { id, store, memory, input, map }
    }

    fn collect(&mut self, raw: &[u8], pos: u64, leaf: index::Hash, events: &mut Vec<index::Occurrence>) {
        assert!(raw.len() <= source::SLAB-12);
        let size = raw.len()+12;
        let start = self.input as usize;
        let input = &mut self.memory.data_mut(&mut self.store)[start..start+size];
        input[..4].copy_from_slice(&1u32.to_le_bytes());
        input[4..8].copy_from_slice(&0u32.to_le_bytes());
        input[8..12].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        input[12..].copy_from_slice(raw);
        let output = self.map.call(&mut self.store,(self.input as i32,size as i32)).unwrap() as u64;
        let ptr = (output>>32) as usize;
        let len = (output as u32) as usize;
        assert!(ptr != 0 && (8..=source::SLAB).contains(&len));
        let mut packet = &self.memory.data(&self.store)[ptr..ptr.checked_add(len).unwrap()];
        assert_eq!(source::word(&mut packet),1);
        let count = source::word(&mut packet) as usize;
        assert!(count <= packet.len()/5);
        for _ in 0..count {
            let len = source::word(&mut packet) as usize;
            let (name, rest) = packet.split_at(len);
            assert!(index::valid_key(name));
            events.push(index::Occurrence { key: name.to_vec(), position: pos, raw_leaf: leaf });
            packet = rest;
        }
        assert!(packet.is_empty());
    }

    fn boot(&self) -> Vec<u8> {
        let mut out = b"CPWASM01".to_vec();
        out.extend_from_slice(&self.id);
        out
    }

    fn frame(&mut self, input: &mut impl Read, expected_base: &mut u64) -> Vec<u8> {
        let mut bytes = [0;8];
        input.read_exact(&mut bytes).unwrap();
        let base = u64::from_be_bytes(bytes);
        assert_eq!(base,*expected_base);
        let (count, tree_catalogue) = source::count_and_catalogue(input);
        *expected_base = base.checked_add(u64::from(count)).unwrap();
        source::frame(input,self.id,base,count,tree_catalogue,|raw,pos,leaf,events| self.collect(raw,pos,leaf,events))
    }
}

#[cfg(target_os = "zkvm")]
risc0_zkvm::guest::entry!(guest_main);

#[cfg(all(target_os = "zkvm", not(feature = "carry-reference")))]
fn guest_main() {
    use risc0_zkvm::guest::env;
    let mut policy = {
        let mut input = env::stdin();
        let mut header = [0;8];
        input.read_exact(&mut header).unwrap();
        assert_eq!(&header,b"CPBOOT01");
        let len = source::word(&mut input) as usize;
        assert!(0 < len && len <= 64*1024*1024);
        let mut module = vec![0;len];
        input.read_exact(&mut module).unwrap();
        assert_eq!(input.read(&mut [0]).unwrap(),0);
        Policy::load(&module)
    };
    env::commit_slice(&policy.boot());
    env::pause(0);
    let mut next = 0;
    loop {
        let journal = policy.frame(&mut env::stdin(),&mut next);
        env::commit_slice(&journal);
        env::pause(0);
    }
}

#[cfg(all(target_os = "zkvm", feature = "carry-reference"))]
fn guest_main() {
    use risc0_zkvm::guest::env;
    use std::io::Cursor;
    let mut input=env::stdin(); let mut magic=[0;8]; input.read_exact(&mut magic).unwrap();
    assert_eq!(&magic,b"RGref001");
    let len=source::word(&mut input) as usize; assert!((1..=64*1024*1024).contains(&len));
    let mut module=vec![0;len]; input.read_exact(&mut module).unwrap();
    let mut policy=Policy::load(&module); let epochs=source::word(&mut input); assert!(epochs>0);
    let mut end=0u64; let mut chain=index::hash(b"CPCHAIN0");
    for _ in 0..epochs {
        let size=source::word(&mut input) as usize; assert!(size<=64*1024*1024);
        let mut frame=vec![0;size];input.read_exact(&mut frame).unwrap();
        let journal=policy.frame(&mut Cursor::new(frame),&mut end);
        assert_eq!(&journal[..8],b"CPSRC001");
        let mut step=b"CPCHAIN1".to_vec();step.extend(chain);step.extend(journal);chain=index::hash(&step);
    }
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    let mut statement=b"CPCARRY1".to_vec();statement.extend(policy.id);statement.extend(end.to_be_bytes());
    statement.extend(epochs.to_be_bytes());statement.extend(chain);env::commit_slice(&statement);
}

#[cfg(not(target_os = "zkvm"))]
fn main() -> std::io::Result<()> {
    use std::{env, fs, io::{self, Write}};
    let mut args = env::args_os().skip(1);
    let module = args.next().expect("expected WASM module and zero or more original source frames");
    let mut policy = Policy::load(&fs::read(module)?);
    let mut output = io::stdout().lock();
    output.write_all(&policy.boot())?;
    let mut next = 0;
    for input in args {
        output.write_all(&policy.frame(&mut fs::File::open(input)?,&mut next))?;
    }
    Ok(())
}
