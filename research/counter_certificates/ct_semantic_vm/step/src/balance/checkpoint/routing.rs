use super::{core::Group, history::{self, Item}, Row};
use crate::{index::{hash, Hash}, read};
use crate::balance::{compact::{divergence, prefix}, digit};
use std::io::Read;

const DEPTH: usize = 128;
const DOMAIN: &[u8] = b"CPROUT01\x01\x00\x00\x02\x00\x04\x00\x28";

pub(super) struct Constants {
    pub nil: Hash,
    pub empty: Hash,
}

impl Constants {
    pub fn new() -> Self { Self {nil: hash(b"NPROUTE0"), empty: hash(b"LMEMPTY1")} }
}

pub(super) fn slot(key: &Hash, level: usize) -> usize {
    digit(key, 2, level, DEPTH) as usize
}

pub(super) fn read_row(input: &mut impl Read) -> Row {
    (read(input), history::read_compact(input))
}

fn push_row(data: &mut Vec<u8>, row: Row) {
    data.extend_from_slice(&row.0);
    row.1.compact(data);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Small {
    Empty,
    Single(Row),
    Array { size: u8, tags: u32, root: Hash },
}

impl Small {
    fn read(input: &mut impl Read) -> Self {
        match read::<1>(input)[0] {
            0 => Self::Empty,
            1 => Self::Single(read_row(input)),
            size @ (2 | 3) => {
                let mut tags = [0; 4];
                input.read_exact(&mut tags[4-usize::from(size)..]).unwrap();
                Self::Array {size, tags: u32::from_be_bytes(tags), root: read(input)}
            }
            _ => panic!("invalid literal size"),
        }
    }

    pub(super) fn make(rows: &[Row]) -> Self {
        match rows {
            [] => Self::Empty,
            &[v] => Self::Single(v),
            _ => {
                assert!(rows.len() <= 3);
                let mut data = b"CPARRAY1".to_vec();
                data.extend_from_slice(&(rows.len() as u16).to_be_bytes());
                let mut tags = 0;
                for (i, &v) in rows.iter().enumerate() {
                    push_row(&mut data,v);
                    tags |= u32::from(v.0[31]) << (8*i);
                }
                Self::Array { size: rows.len() as u8, tags, root: hash(&data) }
            }
        }
    }

    pub(super) fn encode(self, data: &mut Vec<u8>) {
        match self {
            Self::Empty => data.extend_from_slice(&0u16.to_be_bytes()),
            Self::Single(v) => {
                data.extend_from_slice(&1u16.to_be_bytes());
                push_row(data,v);
            }
            Self::Array {size,tags,root} => {
                data.extend_from_slice(&u16::from(size).to_be_bytes());
                data.extend_from_slice(&tags.to_be_bytes()[4-usize::from(size)..]);
                data.extend_from_slice(&root);
            }
        }
    }

    fn open(self, input: &mut impl Read) -> Vec<Row> {
        match self {
            Self::Empty => vec![],
            Self::Single(v) => vec![v],
            Self::Array {size,..} => {
                let rows: Vec<_> = (0..size).map(|_| read_row(input)).collect();
                assert_eq!(Self::make(&rows),self);
                rows
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Descriptor {
    Empty,
    Tip(Hash, Item),
    Page { level: usize, start: Hash, buffer: Small, mask: u8, children: Hash },
}

impl Descriptor {
    fn read(input: &mut impl Read, c: &Constants) -> Self {
        match read::<1>(input)[0] {
            0 => Self::Empty,
            1 => Self::Tip(read(input),Item::read(input)),
            2 => {
                let level = usize::from(read::<1>(input)[0]);
                assert!(level < DEPTH);
                let start = read_prefix(input,level);
                let mask = read::<1>(input)[0];
                assert!(mask < 16 && prefix(start,2,level,DEPTH) == start);
                let children = if mask == 0 {c.empty} else {read(input)};
                Self::Page {level,start,buffer:Small::read(input),mask,children}
            }
            _ => panic!("unknown checkpoint descriptor"),
        }
    }

    pub fn seal(self, c: &Constants) -> Hash { self.seal_in(c,DOMAIN) }

    pub(super) fn seal_in(self, c: &Constants, domain: &[u8]) -> Hash {
        let mut data = domain.to_vec();
        match self {
            Self::Empty => return c.nil,
            Self::Tip(key,item) => {
                data.push(b'L');
                data.extend_from_slice(&key);
                item.encode(&mut data);
            }
            Self::Page {level,start,buffer,mask,children} => {
                data.push(b'P');
                data.push(level as u8);
                let bits = 2*level;
                let n = bits.div_ceil(8);
                let pad = n*8-bits;
                for i in 0..n {
                    let upper = if i > 0 && pad > 0 { start[i-1] << (8-pad) } else { 0 };
                    data.push(upper | (start[i] >> pad));
                }
                data.push(mask);
                if mask != 0 {data.extend_from_slice(&children);}
                buffer.encode(&mut data);
            }
        }
        hash(&data)
    }

    fn representative(self) -> Option<Hash> {
        match self {
            Self::Empty => None,
            Self::Tip(k,_) | Self::Page { start:k,.. } => Some(k),
        }
    }
}

pub(super) fn read_prefix(input: &mut impl Read, level: usize) -> Hash {
    assert!(level < DEPTH);
    read_prefix_bits(input,2*level)
}

pub(super) fn read_prefix_bits(input: &mut impl Read, bits: usize) -> Hash {
    assert!(bits < 256);
    let n = bits.div_ceil(8);
    let offset = n*8-bits;
    let mut wire = [0u8;32];
    input.read_exact(&mut wire[..n]).unwrap();
    let mut start = [0;32];
    if offset > 0 {assert_eq!(wire[0] >> (8-offset),0);}
    for i in 0..n {
        start[i] = wire[i] << offset;
        if offset > 0 && i+1 < n {start[i] |= wire[i+1] >> (8-offset);}
    }
    start
}

pub(super) fn combine(a: Option<Hash>, b: Option<Hash>) -> Option<Hash> {
    match (a,b) {
        (Some(left), Some(right)) => {
            let mut data = [0; 72];
            data[..8].copy_from_slice(b"LMFORK01");
            data[8..40].copy_from_slice(&left);
            data[40..].copy_from_slice(&right);
            Some(hash(&data))
        }
        _ => a.or(b),
    }
}

type Edges = [Option<Hash>; 4];

pub(super) fn buckets(level: usize, rows: &[Row]) -> Vec<(usize,Vec<Row>)> {
    let mut packed: Vec<(Hash,Group)> = Vec::new();
    for &(key,h) in rows {
        let i = packed.iter().position(|v| v.0 == key).unwrap_or_else(|| {
            packed.push((key,Group::default()));
            packed.len()-1
        });
        packed[i].1.push(h);
    }
    let mut result: Vec<(usize,Vec<Row>)> = Vec::new();
    for (key,group) in packed {
        let s = slot(&key,level);
        let i = result.iter().position(|v| v.0 == s).unwrap_or_else(|| {
            result.push((s,Vec::new()));
            result.len()-1
        });
        result[i].1.push((key,group.root()));
    }
    result
}

fn cut(part: u8, touched: u8, old: &Edges, new: &Edges, rest: &mut impl Iterator<Item=Hash>)
    -> (Option<Hash>, Option<Hash>) {
    if part & touched == 0 {
        let hidden = Some(rest.next().unwrap());
        return (hidden,hidden);
    }
    if part.count_ones() == 1 {
        let i = part.trailing_zeros() as usize;
        return (old[i],new[i]);
    }
    let low = part.trailing_zeros();
    let high = part.ilog2();
    let bit = (high ^ low).ilog2();
    let boundary = (high >> bit) << bit;
    let below = (1u8 << boundary)-1;
    let (a,b) = cut(part & below,touched,old,new,rest);
    let (c,d) = cut(part & !below,touched,old,new,rest);
    (combine(a,c),combine(b,d))
}

pub(super) fn step(input: &mut impl Read, first: usize, start: Hash, prior: Hash, rows: &[Row], c: &Constants) -> Descriptor {
    assert!((1..=4).contains(&rows.len()) && first <= DEPTH);
    let old = Descriptor::read(input,c);
    assert_eq!(old.seal(c),prior);
    let mut lo = rows[0].0;
    let mut hi = lo;
    for k in rows.iter().map(|v| v.0).chain(old.representative()) {
        assert_eq!(prefix(k,2,first,DEPTH),start);
        lo = lo.min(k);
        hi = hi.max(k);
    }
    let mut level = if lo == hi {DEPTH} else {divergence(lo,hi,2,DEPTH)};
    if let Descriptor::Page {level: old_level,..} = old {level = level.min(old_level);}
    assert!(level >= first);
    let base = prefix(lo,2,level,DEPTH);
    if level == DEPTH {
        let mut head = match old {
            Descriptor::Empty => None,
            Descriptor::Tip(k,h) => {assert_eq!(k,lo); Some(h)}
            Descriptor::Page {..} => panic!("page at terminal depth"),
        };
        for &(_,h) in rows {head = Some(history::append(input,head,h));}
        return Descriptor::Tip(lo,head.unwrap());
    }
    let (buffer,mut mask,mut children) = match old {
        Descriptor::Page {level:n,buffer,mask,children,..} if n == level => (buffer,mask,children),
        Descriptor::Empty => (Small::Empty,0,c.empty),
        _ => (Small::Empty,1 << slot(&old.representative().unwrap(),level),prior),
    };
    let mut contents = buffer.open(input);
    let old_size = contents.len();
    contents.extend_from_slice(rows);
    if contents.len() < 4 {
        for i in old_size..contents.len() {
            if let Some(last) = contents[..i].iter().rev().find(|v| v.0 == contents[i].0) {
                assert!(last.1.last < contents[i].1.first);
            }
        }
        return Descriptor::Page {level,start:base,buffer:Small::make(&contents),mask,children};
    }
    let groups = buckets(level,&contents[..4]);
    let touched = groups.iter().fold(0u8,|m,(s,_)| m | (1 << s));
    let mut before: Edges = [None;4];
    for (s, value) in before.iter_mut().enumerate() {
        if (mask & touched) & (1 << s) != 0 { *value = Some(read(input)); }
    }
    let n = read::<1>(input)[0];
    assert!(n <= 3);
    let siblings: Vec<Hash> = (0..n).map(|_|read(input)).collect();
    let mut after: Edges = [None;4];
    let mut last = Descriptor::Empty;
    for (s,part) in groups {
        last = step(input,level+1,prefix(part[0].0,2,level+1,DEPTH),before[s].unwrap_or(c.nil),&part,c);
        after[s] = Some(last.seal(c));
    }
    let mut rest = siblings.into_iter();
    let (a,b) = cut(mask|touched,touched,&before,&after,&mut rest);
    assert!(rest.next().is_none());
    assert_eq!(a.unwrap_or(c.empty),children);
    children = b.unwrap();
    mask |= touched;
    if contents.len() == 4 && mask.count_ones() == 1 {return last;}
    Descriptor::Page {level,start:base,buffer:Small::make(&contents[4..]),mask,children}
}
