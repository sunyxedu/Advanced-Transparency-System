//! Certify the complete named occurrence sequence and the actual ordered peak heads at each source cut.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
use wire::{h, hash, Hash, Input};

struct Row {
    name: Vec<u8>,
    position: u64,
    raw: Hash,
}

#[derive(Clone, Copy)]
struct Head {
    count: u64,
    height: u64,
    lo: usize,
    hi: usize,
    digest: Hash,
}

fn leb(mut n: u64, out: &mut Vec<u8>) {
    while n >= 128 {
        out.push((n as u8 & 127) | 128);
        n >>= 7;
    }
    out.push(n as u8);
}

fn coord(row: &Row, out: &mut Vec<u8>) {
    leb(row.name.len() as u64, out);
    out.extend_from_slice(&row.name);
    out.extend_from_slice(&row.position.to_be_bytes());
}

fn head(rows: &[Row], count: u64, height: u64, lo: usize, hi: usize, body: Hash) -> Head {
    let mut data = b"ATS-sort-head-v1\0".to_vec();
    leb(count, &mut data);
    leb(height, &mut data);
    coord(&rows[lo], &mut data);
    if count > 1 {
        coord(&rows[hi], &mut data);
    }
    data.extend_from_slice(&body);
    Head { count, height, lo, hi, digest: hash(&data) }
}

fn ordered_peak(input: &mut Input, rows: &[Row]) -> Head {
    let mut used = vec![false; rows.len()];
    let mut stack = Vec::<Head>::new();
    for _ in 0..rows.len().checked_mul(2).unwrap()-1 {
        match input.byte() {
            0 => {
                let i = input.u32() as usize;
                assert!(i < rows.len() && !used[i]);
                used[i] = true;
                stack.push(head(rows, 1, 0, i, i, rows[i].raw));
            }
            1 => {
                let b = stack.pop().unwrap();
                let a = stack.pop().unwrap();
                let left = &rows[a.hi];
                let right = &rows[b.lo];
                assert!((&left.name, left.position) < (&right.name, right.position));
                let body = h(b"ATS-sort-children-v1\0", &[&a.digest, &b.digest]);
                stack.push(head(rows, a.count+b.count, 1+a.height.max(b.height), a.lo, b.hi, body));
            }
            _ => panic!("invalid ordered catalogue opcode"),
        }
    }
    assert!(stack.len()==1 && stack[0].count==rows.len() as u64 && used.into_iter().all(|v| v));
    stack.pop().unwrap()
}

fn perfect(values: &[Hash]) -> Hash {
    if values.len() == 1 {
        return values[0];
    }
    let (a,b) = values.split_at(values.len()/2);
    h(&[1], &[&perfect(a), &perfect(b)])
}

fn raw_root(peaks: &[(u32, Hash)]) -> Hash {
    peaks.iter().rev().map(|(_, x)| *x).reduce(|b,a| h(&[1], &[&a,&b])).unwrap()
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut private = Vec::new();
    env::stdin().read_to_end(&mut private).unwrap();
    let mut r = Input(&private);
    assert_eq!(r.take(8), b"OCinput1");
    let image = r.hash();
    let journal = r.field();
    env::verify(Digest::from(image), journal).unwrap();
    let mut receipt = Input(journal);
    assert_eq!(receipt.take(8), b"CPCARRY1");
    let policy = receipt.hash();
    let terminal = receipt.u64();
    let epochs = receipt.u32();
    let target = receipt.hash();
    receipt.done();
    assert!(epochs>0);
    let mut out = b"OCcat001".to_vec();
    out.extend(image);
    out.extend(policy);
    out.extend(hash(journal));
    out.extend(epochs.to_be_bytes());
    let mut raw = Vec::<(u32, Hash)>::new();
    let mut issued = Vec::<(usize, Hash)>::new();
    let mut rows = Vec::new();
    let mut base = 0u64;
    let mut chain = hash(b"CPCHAIN0");
    for _ in 0..epochs {
        let count = r.u32();
        assert!(count>0 && count<=1<<20);
        let stop = base.checked_add(u64::from(count)).unwrap();
        assert!(stop<=terminal);
        let mut groups = BTreeMap::<Vec<u8>, native::Group>::new();
        let mut leaves = Vec::with_capacity(count as usize);
        for position in base..stop {
            let leaf = r.hash();
            leaves.push(leaf);
            let names = r.u32();
            let mut last: &[u8] = &[];
            for _ in 0..names {
                let name = r.field();
                assert!(!name.is_empty() && name.len()<=1024 && name.iter().all(|c| (33..=126).contains(c)));
                assert!(last < name);
                last = name;
                groups.entry(name.to_vec()).or_default().push(native::History::atom(position,leaf));
                rows.push(Row { name: name.to_vec(), position, raw: leaf });
            }
        }
        let mut tiles = Vec::new();
        let mut offset = 0usize;
        for width in native::widths(base, u64::from(count)) {
            let end = offset + usize::try_from(width).unwrap();
            let mut value = perfect(&leaves[offset..end]);
            tiles.push(value);
            let mut level = width.ilog2();
            while raw.last().is_some_and(|(l,_)| *l==level) {
                value = h(&[1], &[&raw.pop().unwrap().1, &value]);
                level+=1;
            }
            assert!(raw.last().is_none_or(|(l,_)| *l>level));
            raw.push((level,value));
            offset=end;
        }
        let mut routes = BTreeSet::new();
        let mut named = Vec::new();
        for (name,values) in groups {
            let route = h(b"BRROUT01", &[&name]);
            assert!(routes.insert(route));
            named.push((route,values.root()));
        }
        let statement = native::statement(policy,base,u64::from(count),&tiles,&named);
        chain = h(b"CPCHAIN1", &[&chain,&statement]);
        let n = rows.len();
        let sizes: Vec<_> = (0..usize::BITS).rev().filter(|i| n>>i&1!=0).map(|i| 1usize<<i).collect();
        let keep = issued.iter().zip(&sizes).take_while(|((s,_),z)| s==*z).count();
        issued.truncate(keep);
        let mut start: usize = sizes[..keep].iter().sum();
        for &size in &sizes[keep..] {
            let p = ordered_peak(&mut r,&rows[start..start+size]);
            issued.push((size,p.digest));
            start+=size;
        }
        assert_eq!(start,n);
        out.extend(stop.to_be_bytes());
        out.extend(raw_root(&raw));
        out.extend(chain);
        out.extend((n as u64).to_be_bytes());
        out.extend((issued.len() as u32).to_be_bytes());
        for &(size,digest) in &issued {
            out.extend((size as u64).to_be_bytes());
            out.extend(digest);
        }
        base=stop;
    }
    r.done();
    assert_eq!((base,chain),(terminal,target));
    env::commit_slice(&out);
}
