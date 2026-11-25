use crate::native;
use crate::wire::{h, hash, Hash, Input};
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::BTreeSet;

pub struct Origin<'a> {
    pub image: Hash,
    pub journal_hash: Hash,
    pub policy: Hash,
    pub end: u64,
    pub epochs: u32,
    pub chain: Hash,
    pub base: u64,
    pub names: Vec<&'a [u8]>,
    pub routes: Vec<Hash>,
    target: Hash,
    peaks: Vec<(u32, Hash)>,
    seen: Vec<bool>,
}

pub struct Mapped {
    pub position: u64,
    pub leaf: Hash,
    pub keys: Vec<usize>,
}

pub struct Frame {
    pub root: Hash,
    pub mapped: Vec<Mapped>,
}

impl<'a> Origin<'a> {
    pub fn begin(input: &mut Input<'a>) -> Self {
        let image = input.hash();
        let journal = input.field();
        env::verify(Digest::from(image), journal).unwrap();
        let mut original = Input(journal);
        assert_eq!(original.take(8), b"CPCARRY1");
        let policy = original.hash();
        let end = original.u64();
        let epochs = original.u32();
        let target = original.hash();
        original.done();
        assert!(epochs > 0);

        let mut names = Vec::new();
        let mut routes = Vec::new();
        let mut distinct = BTreeSet::new();
        for _ in 0..input.u32() {
            let name = input.field();
            assert!((1..=1024).contains(&name.len()) && name.iter().all(|b| (33..=126).contains(b)));
            assert!(names.last().is_none_or(|prior| *prior < name));
            let route = h(b"BRROUT01", &[name]);
            assert!(distinct.insert(route));
            names.push(name);
            routes.push(route);
        }
        Self {
            image, journal_hash: hash(journal), policy, end, epochs, target,
            seen: vec![false; names.len()], names, routes,
            chain: hash(b"CPCHAIN0"), base: 0, peaks: Vec::new(),
        }
    }

    pub fn frame(&mut self, input: &mut Input) -> Frame {
        let count = u64::from(input.u32());
        let stop = self.base.checked_add(count).unwrap();
        assert!(count > 0 && count <= 1 << 20 && stop <= self.end);
        let mut tiles = Vec::new();
        for width in native::widths(self.base, count) {
            let mut node = input.hash();
            let mut level = width.ilog2();
            tiles.push(node);
            while self.peaks.last().is_some_and(|p| p.0 == level) {
                node = h(&[1], &[&self.peaks.pop().unwrap().1, &node]);
                level += 1;
            }
            assert!(self.peaks.last().is_none_or(|p| p.0 > level));
            self.peaks.push((level, node));
        }
        let active = input.u32();
        assert!(u64::from(active) <= count);
        let mut mapped = Vec::new();
        let mut atoms = Vec::new();
        let mut previous_position = None;
        for _ in 0..active {
            let delta = u64::from(input.u32());
            assert!(delta < count && previous_position.is_none_or(|p| p < delta));
            previous_position = Some(delta);
            let position = self.base + delta;
            let leaf = input.hash();
            atoms.push(native::History::atom(position, leaf));
            mapped.push(Mapped { position, leaf, keys: Vec::new() });
        }
        let changed = input.u32() as usize;
        assert!(changed <= self.routes.len());
        let mut groups = Vec::new();
        let mut previous_key = None;
        for _ in 0..changed {
            let k = input.u32() as usize;
            assert!(k < self.routes.len() && previous_key.is_none_or(|previous| previous < k));
            previous_key = Some(k);
            self.seen[k] = true;
            let len = input.u32() as usize;
            assert!(len > 0 && len <= mapped.len());
            let mut group = native::Group::default();
            let mut previous = None;
            for _ in 0..len {
                let idx = input.u32() as usize;
                assert!(idx < mapped.len() && previous.is_none_or(|prior| prior < idx));
                previous = Some(idx);
                group.push(atoms[idx]);
                mapped[idx].keys.push(k);
            }
            groups.push((self.routes[k], group.root()));
        }
        assert!(mapped.iter().all(|r| !r.keys.is_empty()));
        let statement = native::statement(self.policy, self.base, count, &tiles, &groups);
        self.chain = h(b"CPCHAIN1", &[&self.chain, &statement]);
        self.base = stop;
        let root = self.peaks.iter().rev().map(|p| p.1)
            .reduce(|right, left| h(&[1], &[&left, &right])).unwrap();
        Frame { root, mapped }
    }

    pub fn finish(&self) {
        assert_eq!((self.base, self.chain), (self.end, self.target));
        assert!(self.seen.iter().all(|used| *used));
    }
}
