//! One raw-only persistent mapper/clock/directory execution.
use crate::wire::{h, hash, Hash, Input};
use risc0_zkvm::guest::env;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
#[path = "../guest/src/class_dictionary.rs"]
mod dictionary;
#[allow(dead_code)]
#[path = "../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
mod birth {
    include!("../step/src/bin/ordered_catalog_cut_source/catalog.rs");
    include!("../step/src/bin/frequency_bank_source/births.rs");
    include!("../step/src/bin/frequency_bank_step/birth_cut.rs");
}
mod post;
#[allow(dead_code)]
mod slots;
use post::{State, Term};

pub fn read<const N: usize>(r: &mut impl Read) -> [u8; N] {
    let mut b = [0; N];
    r.read_exact(&mut b).unwrap();
    b
}
pub fn valid(n: &[u8]) -> bool {
    (1..=1024).contains(&n.len()) && n.iter().all(|v| (33..=126).contains(v))
}
pub trait Mapper {
    fn configure(&mut self, frame: &mut &[u8]) -> Hash;
    fn emit(&mut self, raw: &[u8], f: &mut dyn FnMut(&[u8]));
}

#[derive(Default)]
struct Peaks(Vec<(u32, Hash)>);
impl Peaks {
    fn push(&mut self, mut level: u32, mut node: Hash) {
        while self.0.last().is_some_and(|p| p.0 == level) {
            node = h(&[1], &[&self.0.pop().unwrap().1, &node]);
            level += 1;
        }
        assert!(self.0.last().is_none_or(|p| p.0 > level));
        self.0.push((level, node));
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .map(|p| p.1)
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
}

struct Entry {
    slot: usize,
    route: Hash,
    state: State,
}
struct Frequency {
    policy: Hash,
    epoch: u32,
    end: u64,
    raw: Peaks,
    chain: Hash,
    history: Peaks,
    keys: BTreeMap<Vec<u8>, Entry>,
    source_ids: BTreeSet<Hash>,
    post_ids: BTreeSet<Hash>,
    banks: slots::Banks,
    birth: Hash,
    serial: u64,
    last_view: Vec<u8>,
}

impl Frequency {
    fn new(policy: Hash) -> Self {
        Self {
            policy,
            epoch: 0,
            end: 0,
            raw: Peaks::default(),
            chain: hash(b"CPCHAIN0"),
            history: Peaks::default(),
            keys: BTreeMap::new(),
            source_ids: BTreeSet::new(),
            post_ids: BTreeSet::new(),
            banks: slots::Banks::new(Vec::new()),
            birth: hash(b"ATS-sort-empty-v1\0"),
            serial: 0,
            last_view: Vec::new(),
        }
    }
    fn frame(&mut self, mut input: &[u8], mapper: &mut impl Mapper) {
        assert_eq!(&read::<8>(&mut input), b"CPCLASS1");
        let base = u64::from_be_bytes(read(&mut input));
        assert_eq!(base, self.end);
        let count = u32::from_le_bytes(read(&mut input));
        assert!((1..=1 << 20).contains(&count));
        let mut dict = dictionary::Dictionary::load(&mut input);
        let mut source: Vec<_> = dict
            .members
            .iter()
            .map(|_| native::Group::default())
            .collect();
        let mut posting: Vec<Vec<Term>> = vec![Vec::new(); source.len()];
        let mut hits = vec![0usize; source.len()];
        let mut touched = Vec::new();
        let mut raw_buffer = Vec::new();
        let mut tiles = Vec::new();
        let mut p = base;
        for width in native::widths(base, u64::from(count)) {
            let mut part = Peaks::default();
            for _ in 0..width {
                let len = u32::from_le_bytes(read(&mut input)) as usize;
                assert!(len <= 4 * 1024 * 1024 - 12);
                raw_buffer.resize(1 + len, 0);
                input.read_exact(&mut raw_buffer[1..]).unwrap();
                let value = hash(&raw_buffer);
                part.push(0, value);
                let mut degree = 0u32;
                mapper.emit(&raw_buffer[1..], &mut |name| {
                    let i = dict.lookup(name);
                    let slot = &mut dict.slots[i];
                    if slot.last != Some(p) {
                        slot.last = Some(p);
                        if hits[slot.class] == 0 {
                            touched.push(slot.class);
                        }
                        hits[slot.class] += 1;
                        degree += 1;
                    }
                });
                if degree > 0 {
                    let atom = native::History::atom(p, value);
                    let post = Term {
                        value: h(b"IncAtom1", &[&p.to_be_bytes(), &value]),
                        shared: degree > 1,
                    };
                    for c in touched.drain(..) {
                        assert_eq!(hits[c], dict.members[c]);
                        hits[c] = 0;
                        source[c].push(atom);
                        posting[c].push(post);
                    }
                }
                p += 1;
            }
            let v = part.root();
            tiles.push(v);
            self.raw.push(width.ilog2(), v);
        }
        assert!(dict.slots.iter().all(|s| s.last.is_some()));
        let heads: Vec<_> = source.iter().map(|g| g.root()).collect();
        let old_n = self.banks.keys;
        let mode = read::<1>(&mut input)[0];
        assert!(mode <= 2);
        let mut dag = post::Combiner::new(mode == 2);
        let mut transitions = BTreeMap::<(u64, usize), (State, Hash)>::new();
        let mut fresh = Vec::new();
        let mut groups = Vec::new();
        for s in &dict.slots {
            if !self.keys.contains_key(&s.name) {
                let route = h(b"BRROUT01", &[&s.name]);
                let id = h(b"IncName1", &[&s.name]);
                assert!(self.source_ids.insert(route) && self.post_ids.insert(id));
                let slot = self.banks.enroll(id);
                self.keys.insert(
                    s.name.clone(),
                    Entry {
                        slot,
                        route,
                        state: State::default(),
                    },
                );
                fresh.push(s.name.as_slice());
            }
            let e = self.keys.get_mut(&s.name).unwrap();
            groups.push((e.route, heads[s.class]));
            let key = (e.state.id, s.class);
            let cached = if mode == 0 {
                None
            } else {
                transitions.get(&key).cloned()
            };
            let (state, root) = cached.unwrap_or_else(|| {
                self.serial = self.serial.checked_add(1).unwrap();
                let result = dag.extend(&e.state, &posting[s.class], self.serial);
                if mode != 0 {
                    transitions.insert(key, result.clone());
                }
                result
            });
            e.state = state;
            self.banks.from_observed(
                e.slot,
                heads[s.class].last,
                posting[s.class].len() as u64,
                root,
            );
        }
        let mut r = Input(input);
        let mut names: Vec<_> = dict.slots.iter().map(|s| s.name.as_slice()).collect();
        for _ in 0..r.u32() {
            let key = r.field();
            assert!(valid(key));
            names.push(key);
        }
        names.sort_unstable();
        assert!(names.windows(2).all(|a| a[0] < a[1]));
        let ids: Vec<_> = fresh
            .iter()
            .map(|k| u32::try_from(names.binary_search(k).unwrap()).unwrap())
            .collect();
        self.birth = birth::Births::new(names).extend_cut(&mut r, &ids, old_n, self.birth);
        r.done();
        let banks = self.banks.finish();
        self.chain = h(
            b"CPCHAIN1",
            &[
                &self.chain,
                &native::statement(self.policy, base, u64::from(count), &tiles, &groups),
            ],
        );
        self.end = p;
        self.epoch = self.epoch.checked_add(1).unwrap();
        let raw = self.raw.root();
        let mut view = self.end.to_be_bytes().to_vec();
        view.extend(raw);
        view.extend(self.chain);
        for v in [
            self.banks.through,
            self.banks.occurrences,
            self.banks.incidence,
            self.banks.keys,
        ] {
            view.extend(v.to_be_bytes());
        }
        view.extend(self.birth);
        view.extend(banks);
        self.history
            .push(0, h(b"\0FQentry1", &[&self.epoch.to_be_bytes(), &view]));
        self.last_view = view;
    }
    fn journal(&self) -> Vec<u8> {
        let mut out = b"DFQraw01CPCARRY1".to_vec();
        out.extend(self.policy);
        out.extend(self.end.to_be_bytes());
        out.extend(self.epoch.to_be_bytes());
        out.extend(self.chain);
        out.extend_from_slice(&self.last_view[8..40]);
        out.extend_from_slice(&self.last_view[72..]);
        out.extend(self.history.root());
        out
    }
}

#[no_mangle]
pub static mut LOG_FRAME_ACTIVE: u32 = 0;

pub fn run(mut policy: impl Mapper) {
    let mut input = env::stdin();
    let mut state = None;
    let mut frame = Vec::new();
    loop {
        let n = u32::from_be_bytes(read(&mut input)) as usize;
        let padding = u32::from_be_bytes(read(&mut input));
        frame.resize(n, 0);
        input.read_exact(&mut frame).unwrap();
        let mut body = frame.as_slice();
        let id = policy.configure(&mut body);
        let state = state.get_or_insert_with(|| Frequency::new(id));
        assert_eq!(state.policy, id);
        unsafe {
            std::ptr::write_volatile(
                &raw mut LOG_FRAME_ACTIVE,
                state.epoch.checked_add(1).unwrap(),
            );
        }
        state.frame(body, &mut policy);
        for i in 0..padding {
            std::hint::black_box(i);
        }
        unsafe {
            std::ptr::write_volatile(&raw mut LOG_FRAME_ACTIVE, 0);
        }
        match read::<1>(&mut input)[0] {
            0 => {
                assert_eq!(input.read(&mut [0]).unwrap(), 0);
                env::commit_slice(&state.journal());
                return;
            }
            1 => (),
            _ => panic!("invalid continuation byte"),
        }
    }
}
