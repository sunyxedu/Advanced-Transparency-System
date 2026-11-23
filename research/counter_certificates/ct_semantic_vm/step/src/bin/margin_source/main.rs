//! Project authenticated per-raw fanout, row quotas and extrema from a genuine original CARRY stream.
#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;

use native::History;
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::BTreeSet;
use std::io::Read;
use wire::{h, hash, Hash, Input};

#[derive(Default)]
struct Peaks(Vec<(u64, Hash)>);
impl Peaks {
    fn add(&mut self, mut width: u64, mut node: Hash) {
        while self.0.last().is_some_and(|x| x.0 == width) {
            node = h(&[1], &[&self.0.pop().unwrap().1, &node]);
            width = width.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|x| x.0 > width));
        self.0.push((width, node));
    }
    fn root(&self) -> Hash {
        self.0.iter().rev().map(|x| x.1)
            .reduce(|right, left| h(&[1], &[&left, &right]))
            .unwrap_or_else(|| hash(b""))
    }
}

fn descriptor(r: &mut Input) -> History {
    let tag = r.byte();
    let first = r.u64();
    let (last, count) = match tag {
        0 => (first, 1),
        1 => (r.u64(), r.u64()),
        _ => panic!("invalid native history"),
    };
    let value = History {first, last, count, root: r.hash()};
    value.check();
    assert_eq!(tag == 0, count == 1);
    value
}

fn span(diff: &mut [i64], low: usize, high: usize) {
    diff[low] += 1;
    diff[high] -= 1;
}

fn recover(r: &mut Input, first: u64, end: u64, g: History, diff: &mut [i64]) {
    let mut todo = vec![g];
    while let Some(group) = todo.pop() {
        assert!(first <= group.first && group.last < end);
        let low = (group.first-first) as usize;
        let high = (group.last-first+1) as usize;
        if group.count == (high-low) as u64 {
            span(diff, low, high);
        } else if group.count == 2 {
            span(diff, low, low+1);
            span(diff, high-1, high);
        } else {
            let l = descriptor(r);
            let right = descriptor(r);
            assert_eq!(History::join(l, right), group);
            todo.push(right);
            todo.push(l);
        }
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"MFinput1");
    let image = r.hash();
    let previous = r.take(84);
    let mut p = Input(previous);
    assert_eq!(p.take(8), b"CPCARRY1");
    let policy = p.hash();
    let terminal = p.u64();
    let epochs = p.u32();
    let expected = p.hash();
    p.done();
    assert!(epochs > 0 && u64::from(epochs) <= terminal);
    env::verify(Digest::from(image), previous).unwrap();

    let mut base = 0u64;
    let mut chain = hash(b"CPCHAIN0");
    let mut raw = Peaks::default();
    let mut frames = Peaks::default();
    for epoch in 1..=epochs {
        let n = r.u32();
        assert!((1..=1<<20).contains(&n));
        let end = base.checked_add(u64::from(n)).unwrap();
        assert!(end <= terminal);
        let count = r.u32();
        let mut tiles = Vec::new();
        for w in native::widths(base,u64::from(n)) {
            let v = r.hash(); raw.add(w,v); tiles.push(v);
        }
        let mut diff = vec![0i64; n as usize + 1];
        let mut seen = BTreeSet::new();
        let mut groups = Vec::new();
        let mut bounds = b"MFbounds".to_vec();
        let mut totals = b"MFtotals".to_vec();
        bounds.extend(count.to_be_bytes()); totals.extend(count.to_be_bytes());
        for _ in 0..count {
            let k = r.hash();
            assert!(seen.insert(k));
            let g = descriptor(&mut r);
            recover(&mut r, base, end, g, &mut diff);
            groups.push((k,g));
            totals.extend(k); totals.extend(g.count.to_be_bytes());
            bounds.extend(k); bounds.extend(g.first.to_be_bytes()); bounds.extend(g.last.to_be_bytes());
            bounds.extend(g.count.to_be_bytes());
        }
        let mut fan = b"MFfan001".to_vec(); fan.extend(n.to_be_bytes());
        let mut live = 0i64;
        for x in &diff[..n as usize] {
            live += x;
            assert!(0 <= live && live <= i64::from(count));
            fan.extend((live as u32).to_be_bytes());
        }
        assert_eq!(live+diff[n as usize],0);
        let statement = native::statement(policy,base,u64::from(n),&tiles,&groups);
        chain = h(b"CPCHAIN1",&[&chain,&statement]);
        frames.add(1,h(&[0],&[b"MFframe1",&epoch.to_be_bytes(),&base.to_be_bytes(),&n.to_be_bytes(),
                              &raw.root(),&hash(&bounds),&hash(&totals),&hash(&fan)]));
        base=end;
    }
    r.done();assert_eq!(base,terminal);assert_eq!(chain,expected);
    let mut out=b"MFclaim1".to_vec();out.extend(image);out.extend(previous);
    out.extend(raw.root());out.extend(frames.root());env::commit_slice(&out);
}
