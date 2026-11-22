//! Certify original frame cutoffs without reading the source's per-key group bodies.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, hash, Hash, Input};

struct Forest(Vec<(u64, Hash)>);

impl Forest {
    fn read(r: &mut Input, size: u64, root: Hash) -> Self {
        let mut peaks = Vec::new();
        for j in (0..64).rev() {
            if (size >> j) & 1 == 1 {
                peaks.push((1u64 << j, r.hash()));
            }
        }
        let f = Forest(peaks);
        assert_eq!(f.root(), root);
        f
    }

    fn add(&mut self, mut width: u64, mut value: Hash) {
        while self.0.last().is_some_and(|(w, _)| *w == width) {
            value = h(&[1], &[&self.0.pop().unwrap().1, &value]);
            width = width.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|(w, _)| *w > width));
        self.0.push((width, value));
    }

    fn root(&self) -> Hash {
        let mut nodes = self.0.iter().rev().map(|(_, v)| v);
        match nodes.next() {
            None => hash(b""),
            Some(last) => nodes.fold(*last, |acc, left| h(&[1], &[left, &acc])),
        }
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"SHinput1");
    let image = r.hash();
    let policy = r.hash();
    let initial = r.0;
    let mut epoch = r.u32();
    let mut size = r.u64();
    let mut chain = r.hash();
    let mut raw = r.hash();
    let catalogue = r.hash();
    let old = &initial[..initial.len() - r.0.len()];
    if epoch == 0 {
        assert_eq!(size, 0);
        assert_eq!(chain, hash(b"CPCHAIN0"));
    }
    assert!((epoch == 0) == (size == 0));
    let mut originals = Forest::read(&mut r, size, raw);
    let mut history = Forest::read(&mut r, u64::from(epoch), catalogue);
    let count = r.u32();
    assert!(count > 0 && epoch.checked_add(count).is_some());
    for _ in 0..count {
        let n = r.u32();
        let groups = r.u32();
        let names = r.hash();
        assert!((1..=1 << 20).contains(&n));
        if groups == 0 {
            assert_eq!(names, h(b"CPGRPS01", &[&0u32.to_be_bytes()]));
        }
        let start = size;
        let end = size.checked_add(u64::from(n)).unwrap();
        let mut cells = Vec::new();
        while size < end {
            let height = (end - size).ilog2().min(size.trailing_zeros());
            let width = 1u64 << height;
            let digest = r.hash();
            cells.extend(digest);
            originals.add(width, digest);
            size += width;
        }
        let forest = h(
            b"CPRAWS01",
            &[&((cells.len() / 32) as u32).to_be_bytes(), &cells],
        );
        chain = h(
            b"CPCHAIN1",
            &[
                &chain,
                b"CPSRC001",
                &policy,
                &start.to_be_bytes(),
                &u64::from(n).to_be_bytes(),
                &groups.to_be_bytes(),
                &forest,
                &names,
            ],
        );
        raw = originals.root();
        epoch += 1;
        history.add(
            1,
            h(
                &[0],
                &[
                    b"SHview01",
                    &epoch.to_be_bytes(),
                    &size.to_be_bytes(),
                    &raw,
                    &chain,
                ],
            ),
        );
    }
    r.done();
    let mut source = b"CPCARRY1".to_vec();
    source.extend(policy);
    source.extend(size.to_be_bytes());
    source.extend(epoch.to_be_bytes());
    source.extend(chain);
    env::verify(Digest::from(image), &source[..]).unwrap();
    let mut claim = b"SHclaim1".to_vec();
    claim.extend(image);
    claim.extend(policy);
    claim.extend(old);
    claim.extend(epoch.to_be_bytes());
    claim.extend(size.to_be_bytes());
    claim.extend(chain);
    claim.extend(raw);
    claim.extend(history.root());
    env::commit_slice(&claim);
}
