//! Prove exact independently truncated CARRY journals from the same original prefix execution.
#![no_main]

use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::{BTreeMap, BTreeSet}, io::Read};

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
pub mod index { pub use super::wire::{hash, Hash}; }
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod original;
#[allow(dead_code)]
#[path = "../../../../checkpoint_carry.rs"]
mod carry;
use original::History;
use wire::{h, hash, Hash, Input};

fn crosses(cuts: &[u64], first: u64, last: u64) -> bool {
    cuts.get(cuts.partition_point(|&v| v <= first)).is_some_and(|&v| v <= last)
}

#[derive(Clone, Default)]
struct Frontier(Vec<(u64, Hash)>);

impl Frontier {
    fn push(&mut self, mut width: u64, mut node: Hash) {
        while self.0.last().is_some_and(|p| p.0 == width) {
            node = h(&[1], &[&self.0.pop().unwrap().1, &node]);
            width = width.checked_mul(2).unwrap();
        }
        assert!(self.0.last().is_none_or(|v| v.0 > width));
        self.0.push((width, node));
    }
    fn root(&self) -> Hash {
        self.0.iter().rev().map(|p| p.1).reduce(|b,a| h(&[1], &[&a,&b])).unwrap()
    }
}

type Raw = BTreeMap<(u64, u64), Hash>;
fn raw(r: &mut Input, a: u64, w: u64, cuts: &[u64], nodes: &mut Raw) -> Hash {
    let value = if crosses(cuts, a, a+w-1) {
        let left = raw(r, a, w/2, cuts, nodes);
        let right = raw(r, a+w/2, w/2, cuts, nodes);
        h(&[1], &[&left,&right])
    } else { r.hash() };
    nodes.insert((a,w), value);
    value
}

struct Group {
    value: History,
    children: Option<Box<(Group, Group)>>,
}

impl Group {
    fn read(r: &mut Input, a: u64, b: u64, n: u64, cuts: &[u64]) -> Self {
        assert!(a <= b && n > 0 && n <= b-a+1 && (n == 1) == (a == b));
        if !crosses(cuts, a, b) {
            return Self { value: History{first:a,last:b,count:n,root:r.hash()}, children:None };
        }
        let width = 1 << (n-1).ilog2();
        let mid = if width == 1 { a } else { r.u64() };
        let start = if n-width == 1 { b } else { r.u64() };
        assert!(a <= mid && mid < start && start <= b);
        let left = Self::read(r, a, mid, width, cuts);
        let right = Self::read(r, start, b, n-width, cuts);
        Self { value: History::join(left.value,right.value), children:Some(Box::new((left,right))) }
    }
    fn prefix(&self, t: u64) -> Option<History> {
        if t <= self.value.first { return None; }
        if t > self.value.last { return Some(self.value); }
        let (left,right) = self.children.as_deref().unwrap();
        if t <= left.value.last { return left.prefix(t); }
        if t <= right.value.first { return Some(left.value); }
        Some(History::join(left.value, right.prefix(t).unwrap()))
    }
}

fn opaque(policy: &Hash, base: u64, n: u64, terms: u32, tiles: &[Hash], names: Hash) -> Vec<u8> {
    let mut raw=b"CPRAWS01".to_vec();
    raw.extend(u32::try_from(tiles.len()).unwrap().to_be_bytes());
    for v in tiles { raw.extend(v); }
    let mut out=b"CPSRC001".to_vec();
    out.extend(policy); out.extend(base.to_be_bytes()); out.extend(n.to_be_bytes());
    out.extend(terms.to_be_bytes()); out.extend(hash(&raw)); out.extend(names);
    out
}

fn row(t: u64, epoch: u32, chain: Hash, raw: Hash) -> Hash {
    h(&[0], &[b"BUrow001", &t.to_be_bytes(), &epoch.to_be_bytes(), &chain, &raw])
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes=Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r=Input(&bytes);
    assert_eq!(r.take(8), b"BUinput1");
    let image=r.hash();
    let source=r.take(84);
    let mut claim=Input(source);
    assert_eq!(claim.take(8), b"CPCARRY1");
    let policy=claim.hash();
    let end=claim.u64();
    let epochs=claim.u32();
    let parent_chain=claim.hash();
    env::verify(Digest::from(image), source).unwrap();
    let count=r.u32();
    assert!(count>0 && u64::from(count)<=end && count as usize<=r.0.len()/8);
    let cuts: Vec<_>=(0..count).map(|_|r.u64()).collect();
    assert!(cuts[0]>0 && cuts[cuts.len()-1]<=end && cuts.windows(2).all(|w|w[0]<w[1]));
    let mut old=hash(b"CPCHAIN0");
    let mut whole=Frontier::default();
    let mut catalogue=Frontier::default();
    let mut base=0u64;
    let mut index=0;
    for epoch in 1..=epochs {
        let n=u64::from(r.u32());
        let groups=r.u32();
        let stop=base.checked_add(n).unwrap();
        assert!((1..=1<<20).contains(&n) && stop<=end);
        let next=cuts.partition_point(|&t| t<stop);
        let within=&cuts[index..next];
        let widths=original::widths(base,n);
        let mut p=base;
        let mut known=Raw::new();
        let mut tiles=Vec::new();
        for &w in &widths {
            tiles.push(raw(&mut r,p,w,within,&mut known)); p+=w;
        }
        let full=if within.is_empty() {
            opaque(&policy,base,n,groups,&tiles,r.hash())
        } else {
            let mut keys=BTreeSet::new();
            let mut handles=Vec::new();
            for _ in 0..groups {
                let k=r.hash();
                assert!(keys.insert(k));
                let a=r.u64(); let b=r.u64(); let len=r.u64();
                assert!(base<=a && b<stop);
                handles.push((k,Group::read(&mut r,a,b,len,within)));
            }
            for &t in within {
                let mut prefix=whole.clone();
                let mut start=base;
                let mut pieces=Vec::new();
                for w in original::widths(base,t-base) {
                    let v=known[&(start,w)]; prefix.push(w,v); pieces.push(v); start+=w;
                }
                let selected: Vec<_>=handles.iter().filter_map(|(k,g)|g.prefix(t).map(|v|(*k,v))).collect();
                let m=original::statement(policy,base,t-base,&pieces,&selected);
                let c=carry::add(old,m.as_slice().try_into().unwrap(),hash);
                catalogue.push(1,row(t,epoch,c,prefix.root()));
            }
            let rows: Vec<_>=handles.iter().map(|(k,g)|(*k,g.value)).collect();
            original::statement(policy,base,n,&tiles,&rows)
        };
        index=next;
        old=carry::add(old,full.as_slice().try_into().unwrap(),hash);
        for (w,v) in widths.into_iter().zip(tiles) { whole.push(w,v); }
        if cuts.get(index)==Some(&stop) {
            catalogue.push(1,row(stop,epoch,old,whole.root())); index+=1;
        }
        base=stop;
    }
    r.done();
    assert_eq!((base,index,old),(end,cuts.len(),parent_chain));
    let mut out=b"BUcert01".to_vec();
    out.extend(image); out.extend(source); out.extend(whole.root());
    out.extend(count.to_be_bytes()); out.extend(catalogue.root());
    env::commit_slice(&out);
}
