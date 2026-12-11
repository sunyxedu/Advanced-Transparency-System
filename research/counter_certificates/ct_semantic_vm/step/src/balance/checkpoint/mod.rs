use crate::{index::{hash, Hash}, read, MAPPER};
use super::joint_binary::{self,BinaryValue};
use std::{collections::BTreeMap, io::Read};

#[allow(dead_code)]
mod core { include!("../../../../checkpoint_hash.rs"); }
mod history;
mod routing;
mod shared;
mod bucket;
mod balanced;
mod repeated;
mod repeat_tape;
mod refine;
pub mod view;
pub mod catalogue;
mod snapshot;
include!("../../../../checkpoint_modes.rs");
pub use core::{History,statement as source_statement,widths as source_widths};

pub type Row = (Hash, History);

fn raw_join(left: Hash, right: Hash) -> Hash {
    let mut bytes = [0; 65];
    bytes[0] = 1;
    bytes[1..33].copy_from_slice(&left);
    bytes[33..].copy_from_slice(&right);
    hash(&bytes)
}

fn fold(peaks: &[(u64, Hash)]) -> Hash {
    peaks.iter().rev().map(|v| v.1).reduce(|suffix,left| raw_join(left,suffix)).unwrap_or_else(||hash(&[]))
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct WideHead { last:u64, count:u64, posting:Hash }

impl BinaryValue for WideHead {
    fn read_value(input:&mut impl Read) -> Self {
        let h=Self {last:u64::from_be_bytes(read(input)),count:u64::from_be_bytes(read(input)),posting:read(input)};
        assert!(h.count>0 && h.count<=h.last);
        h
    }
    fn leaf_hash(self,key:Hash) -> Hash {
        let mut bytes=[0u8;88];
        bytes[..8].copy_from_slice(b"BMLEAF01");
        bytes[8..40].copy_from_slice(&key);
        bytes[40..48].copy_from_slice(&self.last.to_be_bytes());
        bytes[48..56].copy_from_slice(&self.count.to_be_bytes());
        bytes[56..].copy_from_slice(&self.posting);
        hash(&bytes)
    }
}

fn binary_head(item: history::Item) -> WideHead {
    let mut data = b"NPBHEAD1".to_vec();
    item.encode(&mut data);
    WideHead { last:item.history.last.checked_add(1).unwrap(), count:item.history.count, posting:hash(&data) }
}

fn joint(input: &mut impl Read, root: Hash, rows: &[Row]) -> Hash {
    if rows.is_empty() {
        return root;
    }
    let empty = hash(b"BMEMPTY1");
    let mut known = BTreeMap::new();
    let cut = joint_binary::decode_values(input,None,&mut known,&[]);
    assert_eq!(cut.as_ref().map_or(empty,|c| c.hash), root);
    let mut leaves = Vec::with_capacity(rows.len());
    for &(key, h) in rows {
        let old = match read::<1>(input)[0] {
            0 => None,
            1 => Some(history::Item::read(input)),
            _ => panic!("invalid old posting type"),
        };
        assert_eq!(known.get(&key).copied(),old.map(binary_head));
        let next = binary_head(history::append(input, old, h));
        leaves.push((key,next.leaf_hash(key)));
    }
    leaves.sort_unstable_by_key(|v| v.0);
    assert!(leaves.windows(2).all(|v| v[0].0 < v[1].0));
    joint_binary::merge(cut.as_ref(),&leaves,empty)
}

fn compact_joint(input: &mut impl Read, root: Hash, rows: &[Row]) -> Hash {
    if rows.is_empty() {return root;}
    let empty = hash(b"BMEMPTY1");
    let mut previous = Vec::with_capacity(rows.len());
    let mut changes = Vec::with_capacity(rows.len());
    for &(key,h) in rows {
        let (old,new) = history::compact_update(input,None,h);
        previous.push((key,old.map(binary_head)));
        changes.push((key,binary_head(new).leaf_hash(key)));
    }
    let mut known = BTreeMap::new();
    let cut = joint_binary::decode_values(input,None,&mut known,&previous);
    assert_eq!(cut.as_ref().map_or(empty,|c| c.hash),root);
    for (key,old) in previous {
        assert_eq!(known.get(&key).copied(),old);
    }
    changes.sort_unstable_by_key(|v|v.0);
    assert!(changes.windows(2).all(|w|w[0].0 < w[1].0));
    joint_binary::merge(cut.as_ref(),&changes,empty)
}

pub fn transition(input: impl Read, verify_source: impl FnOnce(&[u8;124])) -> Vec<u8> {
    checked_transition(input, verify_source, Batching::Either, Some(MAPPER))
}

/// Produce the unique per-original-row update even when the private source block spans many rows.
pub fn ordered_transition(input: impl Read, verify_source: impl FnOnce(&[u8;124])) -> Vec<u8> {
    checked_transition(input, verify_source, Batching::Ordered, Some(MAPPER))
}

/// The caller binds the whole published source statement, including the policy fingerprint.
pub fn ordered_source_transition(input: impl Read, verify_source: impl FnOnce(&[u8;124])) -> Vec<u8> {
    checked_transition(input, verify_source, Batching::Ordered, None)
}

pub fn bulk_source_transition(input: impl Read, verify_source: impl FnOnce(&[u8;124])) -> Vec<u8> {
    checked_transition(input, verify_source, Batching::OneBatch, None)
}

enum Batching { Either, Ordered, OneBatch }

fn checked_transition(mut input: impl Read, verify_source: impl FnOnce(&[u8;124]), batching: Batching, pin: Option<Hash>) -> Vec<u8> {
    let header=read::<8>(&mut input);
    let refined=header==*b"CPWIT002";
    assert!(refined || header==*b"CPWIT001");
    let ordered = matches!(batching, Batching::Ordered);
    match batching {
        Batching::Ordered => assert!(refined),
        Batching::OneBatch => assert!(!refined),
        Batching::Either => (),
    }
    let mode = read::<1>(&mut input)[0];
    assert!(valid_mode(mode));
    let before = read::<72>(&mut input);
    let base = u64::from_be_bytes(before[..8].try_into().unwrap());
    let raw: Hash = before[8..40].try_into().unwrap();
    let root: Hash = before[40..].try_into().unwrap();
    if base == 0 {
        assert_eq!(raw,hash(&[]));
        assert_eq!(root,hash(empty_domain(mode)));
    }
    let source = read::<124>(&mut input);
    let tree_catalogue = pin.is_none() && &source[..8] == b"CPSRC002";
    assert!(tree_catalogue || &source[..8] == b"CPSRC001");
    let policy: Hash=source[8..40].try_into().unwrap();
    if let Some(expected)=pin {assert_eq!(policy,expected);}
    assert_eq!(source[40..48],before[..8]);
    let n = u64::from_be_bytes(source[48..56].try_into().unwrap());
    let keys = u32::from_be_bytes(source[56..60].try_into().unwrap()) as usize;
    assert!((1..=1 << 20).contains(&n) && keys <= 1 << 24);
    let end = base.checked_add(n).unwrap();
    verify_source(&source);
    let mut peaks = Vec::new();
    for bit in (0..base.checked_ilog2().map_or(0,|n| n+1)).rev() {
        let size = 1 << bit;
        if base & size != 0 {
            peaks.push((size,read(&mut input)));
        }
    }
    assert_eq!(fold(&peaks),raw);
    let mut forest = Vec::new();
    for mut width in core::widths(base,n) {
        let mut next: Hash = read(&mut input);
        forest.push(next);
        while peaks.last().is_some_and(|p| p.0 == width) {
            next = raw_join(peaks.pop().unwrap().1,next);
            width *= 2;
        }
        assert!(peaks.last().is_none_or(|p| p.0 > width));
        peaks.push((width,next));
    }
    let mut rows = Vec::new();
    for _ in 0..keys {
        rows.push((read(&mut input),history::read_compact(&mut input)));
    }
    assert_eq!(core::catalog_statement(policy,base,n,&forest,&rows,tree_catalogue), source);
    let root=if refined {checked_refinements(&mut input,mode,root,base,n,&rows,ordered)}
             else {directory(&mut input,mode,root,&rows)};
    let mut journal = b"CPSTEP01".to_vec();
    journal.extend_from_slice(&policy);
    journal.push(mode);
    journal.extend_from_slice(&before);
    journal.extend_from_slice(&end.to_be_bytes());
    journal.extend_from_slice(&fold(&peaks));
    journal.extend_from_slice(&root);
    journal
}

/// Apply the same directory predicate when a caller already computed the original source rows.
fn apply(input:&mut impl Read,mode:u8,mut root:Hash,rows:&[Row])->Hash {
    assert!(valid_mode(mode));
    if mode == 1 {
        let c = routing::Constants::new();
        for part in rows.chunks(4) {
            root = routing::step(input,0,[0;32],root,part,&c).seal(&c);
        }
    } else if mode == 3 {
        root = shared::apply(input,root,rows,&routing::Constants::new());
    } else if mode == 4 {
        root = compact_joint(input,root,rows);
    } else if mode == 7 || mode==9 {
        root=balanced::apply(input,root,rows,mode==9);
    } else if mode >= 5 {
        root = bucket::apply(input,root,rows,mode == 6);
    } else {
        root = joint(input,root,rows);
    }
    root
}

pub fn directory(mut input:impl Read,mode:u8,root:Hash,rows:&[Row])->Hash {
    let new=apply(&mut input,mode,root,rows);
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    new
}

pub fn refined_packets(input:&mut impl Read,base:u64,count:u64,stride:u32,rows:&[Row])->Vec<Vec<Row>> {
    refine::packets(input,base,count,stride,rows)
}

pub fn refined_directory(input:impl Read,mode:u8,root:Hash,base:u64,count:u64,rows:&[Row])->Hash {
    checked_refinements(input,mode,root,base,count,rows,false)
}

fn checked_refinements(mut input:impl Read,mode:u8,mut root:Hash,base:u64,count:u64,rows:&[Row],ordered:bool)->Hash {
    assert!(valid_mode(mode));
    let stride=u32::from_be_bytes(read(&mut input));
    assert!(!ordered || stride == 1);
    for packet in refined_packets(&mut input,base,count,stride,rows) {
        if !packet.is_empty() {root=apply(&mut input,mode,root,&packet);}
    }
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    root
}
