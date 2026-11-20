use super::{core::Group, history, routing::{self,Constants,Descriptor,Small}, shared, Row};
use crate::{balance::{compact::{divergence,prefix},digit}, index::{hash,Frontier,Hash}, read};
use std::io::Read;

const MAX_TERMINAL: usize = 16;
const LEAF_DOMAIN: &[u8] = b"TBROOT01\x01\x00\x00\x10\x00\x04";
const BUFFERED: &[u8] = b"TBUPPR02\x01\x00\x00\x02\x00\x04\x00\x10\x00";
const BINARY: &[u8] = b"TBUPPR02\x01\x00\x00\x01\x00\x04\x00\x10\x01";
type Entry = (Hash, Hash);

#[derive(Clone,Copy)]
struct Base { count: usize, tags: [u8;MAX_TERMINAL], root: Hash }
#[derive(Clone,Copy)]
struct Tail { count: usize, mask: u64, root: Hash }
#[derive(Clone,Copy)]
struct Bucket { base: Base, tail: Tail }

impl Bucket {
    fn seal(self,limit:usize) -> Hash {
        assert!(self.base.count <= limit && self.tail.count < limit && self.base.count+self.tail.count > 0);
        let mut data = match limit {16=>LEAF_DOMAIN,8=>b"TBROOT01\x01\x00\x00\x08\x00\x04",_=>panic!("unknown terminal profile")}.to_vec();
        data.extend_from_slice(&(self.base.count as u32).to_be_bytes());
        data.extend_from_slice(&(self.tail.count as u32).to_be_bytes());
        if self.base.count != 0 {
            data.extend(self.base.tags[..self.base.count].iter().rev());
            data.extend_from_slice(&self.base.root);
        }
        if self.tail.count != 0 {
            data.extend_from_slice(&self.tail.mask.to_be_bytes());
            data.extend_from_slice(&self.tail.root);
        }
        hash(&data)
    }
}

struct Data { base: Vec<Entry>, tail: Vec<Row> }
struct Lower { state: Bucket, full: Option<Data> }
struct Upper {
    level: usize, start: Hash, rows: Option<Vec<Row>>, size: usize,
    table: Table, vector: Vector,
}
enum Body { Lower(Lower), Upper(Upper) }
struct Node { root: Hash, body: Body }
#[derive(Clone,Copy)]
enum Vector { Root(Hash), Pair(Hash,Hash) }
struct Table {
    mask: u8,
    allowed: Option<u8>,
    children: [Option<Box<Node>>;4],
    siblings: Vec<Hash>,
}

pub(super) struct Params { limit:usize, direct: bool, bits:u8, depth:usize, hashes:Constants, empty:Bucket }
enum LeafChange { Sealed(Hash), Entries(Vec<Entry>) }

impl Params {
    pub(super) fn new(direct: bool) -> Self {
        Self::with_limit(direct,16)
    }

    pub(super) fn with_limit(direct:bool,limit:usize) -> Self {
        assert!(matches!(limit,8|16));
        Self { limit, direct, bits: if direct {1} else {2}, depth:if direct {256} else {128},
            hashes:Constants::new(),empty:Bucket {
                base:Base {count:0,tags:[0;MAX_TERMINAL],root:hash(b"TBEMPTY1")},
                tail:Tail {count:0,mask:0,root:hash(b"TBEMPTY2")},
            }}
    }

    fn prefix(&self,key:Hash,level:usize) -> Hash {prefix(key,self.bits,level,self.depth)}
    fn slot(&self,key:&Hash,level:usize) -> usize {digit(key,self.bits,level,self.depth) as usize}

    fn vector(&self, initial:u8, touched:u8, values:&[Option<Hash>;4], hidden:&[Hash]) -> Vector {
        assert!(touched > 0);
        let mut rest = hidden.iter().copied();
        if self.direct {
            let mut pair = [[0;32];2];
            for s in 0..2 {
                pair[s] = if touched & (1 << s) != 0 {values[s].unwrap()} else {rest.next().unwrap()};
            }
            assert!(rest.next().is_none());
            return Vector::Pair(pair[0],pair[1]);
        }
        let root = shared::project(initial|touched,touched,values,&mut rest);
        assert!(rest.next().is_none());
        Vector::Root(root.unwrap_or(self.hashes.empty))
    }

    fn branch(&self,level:usize,start:Hash,buffer:Small,mask:u8,vector:Vector) -> Hash {
        match vector {
            Vector::Root(root) => {
                assert!(!self.direct);
                Descriptor::Page {level,start,buffer,mask,children:root}.seal_in(&self.hashes,BUFFERED)
            }
            Vector::Pair(left,right) => {
                assert!(self.direct && mask == 3 && buffer == Small::Empty);
                let mut data = BINARY.to_vec();
                data.extend_from_slice(&(level as u16).to_be_bytes());
                let n = level.div_ceil(8);
                let pad = n*8-level;
                for i in 0..n {
                    let upper = if i > 0 && pad > 0 {start[i-1] << (8-pad)} else {0};
                    data.push(upper | (start[i] >> pad));
                }
                data.extend_from_slice(&left);
                data.extend_from_slice(&right);
                hash(&data)
            }
        }
    }

    fn base(&self, entries:&[Entry]) -> Base {
        assert!(entries.len() <= self.limit && entries.windows(2).all(|w|w[0].0 < w[1].0));
        if entries.is_empty() {return self.empty.base;}
        let mut tags = [0;MAX_TERMINAL];
        let mut frontier = Frontier::default();
        for (chunk_no,group) in entries.chunks(4).enumerate() {
            let mut data = Vec::with_capacity(12+group.len()*64);
            data.extend_from_slice(b"TBCHNK01");
            data.extend_from_slice(&(group.len() as u32).to_be_bytes());
            for (j,(key,h)) in group.iter().enumerate() {
                tags[4*chunk_no+j] = key[31];
                data.extend_from_slice(key);
                data.extend_from_slice(h);
            }
            frontier.append(hash(&data));
        }
        Base {count:entries.len(),tags,root:frontier.root()}
    }

    fn parse(&self, input:&mut impl Read, first:usize, start:Hash) -> Option<Box<Node>> {
        let tag = read::<1>(input)[0];
        if tag == 0 {return None;}
        if tag == 1 || tag == 2 {
            let n = usize::from(read::<1>(input)[0]);
            assert!(n <= self.limit);
            let (state,full) = if tag == 1 {
                let mut base = self.empty.base;
                base.count = n;
                if n > 0 {
                    input.read_exact(&mut base.tags[..n]).unwrap();
                    base.tags[..n].reverse();
                    base.root = read(input);
                }
                let count = usize::from(read::<1>(input)[0]);
                assert!(count < self.limit);
                let tail = if count == 0 {self.empty.tail} else {
                    let mask = u64::from_be_bytes(read(input));
                    assert!(mask != 0);
                    Tail {count,mask,root:read(input)}
                };
                (Bucket {base,tail},None)
            } else {
                let mut entries = Vec::new();
                for _ in 0..n {
                    let key:Hash = read(input);
                    assert_eq!(self.prefix(key,first),start);
                    entries.push((key,read(input)));
                }
                let base = self.base(&entries);
                let num = usize::from(read::<1>(input)[0]);
                assert!(num < self.limit);
                let mut rows = Vec::new();
                let mut tail = self.empty.tail;
                for _ in 0..num {
                    let take = usize::from(read::<1>(input)[0]);
                    assert!(take != 0 && rows.len()+take < self.limit);
                    let at = rows.len();
                    for _ in 0..take {
                        let row = routing::read_row(input);
                        assert_eq!(self.prefix(row.0,first),start);
                        rows.push(row);
                    }
                    tail = extend(tail,&rows[at..]);
                }
                (Bucket {base,tail},Some(Data {base:entries,tail:rows}))
            };
            return Some(Box::new(Node {root:state.seal(self.limit),body:Body::Lower(Lower {state,full})}));
        }
        assert_eq!(tag,3);
        let level = usize::from(read::<1>(input)[0]);
        assert!((first..self.depth).contains(&level));
        let point = routing::read_prefix_bits(input,level*usize::from(self.bits));
        assert_eq!(self.prefix(point,first),start);
        let mask = if self.direct {3} else {read::<1>(input)[0]};
        assert!(mask < 16);
        let code = if self.direct {0} else {read::<1>(input)[0]};
        let size = usize::from(code & 127);
        assert!(size < 4);
        let (rows,small) = if code < 128 {
            let v: Vec<_> = (0..size).map(|_|routing::read_row(input)).collect();
            let s = Small::make(&v);
            (Some(v),s)
        } else {
            assert!(size >= 2);
            let mut bytes = [0;4];
            input.read_exact(&mut bytes[4-size..]).unwrap();
            (None,Small::Array {size:size as u8,tags:u32::from_be_bytes(bytes),root:read(input)})
        };
        let touch = read::<1>(input)[0];
        assert!(touch < (if self.direct {4} else {16}));
        let mut children: [Option<Box<Node>>;4] = Default::default();
        let mut siblings = Vec::new();
        let vector = if touch == 0 {
            if self.direct {Vector::Pair(read(input),read(input))}
            else {Vector::Root(if mask==0 {self.hashes.empty} else {read(input)})}
        } else {
            let mut values = [None;4];
            for s in 0..4 {
                if mask & touch & (1 << s) == 0 {continue;}
                let bit = usize::from(self.bits)*level;
                let mut region = point;
                region[bit/8] |= (s as u8) << (8-bit%8-usize::from(self.bits));
                let sub = self.parse(input,level+1,region).unwrap();
                values[s] = Some(sub.root);
                children[s] = Some(sub);
            }
            let len = read::<1>(input)[0];
            assert!(len <= 3);
            siblings = (0..len).map(|_|read(input)).collect();
            self.vector(mask,touch,&values,&siblings)
        };
        let root = self.branch(level,point,small,mask,vector);
        let table = Table {mask,allowed:Some(touch),children,siblings};
        Some(Box::new(Node {root,body:Body::Upper(Upper {level,start:point,rows,size,table,vector})}))
    }
}

fn extend(old:Tail,rows:&[Row]) -> Tail {
    assert!(!rows.is_empty());
    let mut data = b"TBDELTA1".to_vec();
    data.extend_from_slice(&old.root);
    data.extend_from_slice(&(rows.len() as u32).to_be_bytes());
    let mut mask = old.mask;
    for (k,h) in rows {
        mask |= 1u64 << (k[31] & 63);
        data.extend_from_slice(k);
        h.compact(&mut data);
    }
    Tail {count:old.count+rows.len(),mask,root:hash(&data)}
}

pub(super) fn collapse(rows:&[Row]) -> Vec<Row> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < rows.len() {
        let mut stop = i+1;
        while stop < rows.len() && rows[stop].0 == rows[i].0 {stop += 1;}
        if stop == i+1 {out.push(rows[i]);} else {
            let mut group = Group::default();
            for row in &rows[i..stop] {group.push(row.1);}
            out.push((rows[i].0,group.root()));
        }
        i = stop;
    }
    out
}

fn binding(item:history::Item) -> Hash {
    let mut bytes = b"NPBHEAD1".to_vec();
    item.encode(&mut bytes);
    hash(&bytes)
}

struct Span { first:usize, stop:usize, level:usize, children:Vec<usize> }

fn finish_span(tree:&mut Vec<Span>,frame:(usize,Vec<usize>),last:usize) -> usize {
    let (level,mut children) = frame;
    children.push(last);
    let (first,stop) = (tree[children[0]].first,tree[last].stop);
    tree.push(Span {first,stop,level,children});
    tree.len()-1
}

impl Params {
    fn build(&self,entries:&[Entry]) -> Hash {
        if entries.len() <= self.limit {return Bucket {base:self.base(entries),tail:self.empty.tail}.seal(self.limit);}
        let mut tree = vec![Span {first:0,stop:1,level:self.depth,children:Vec::new()}];
        let mut stack:Vec<(usize,Vec<usize>)> = Vec::new();
        let mut span = 0;
        for i in 1..entries.len() {
            assert!(entries[i-1].0 < entries[i].0);
            let level = divergence(entries[i-1].0,entries[i].0,self.bits,self.depth);
            while stack.last().is_some_and(|f|f.0 > level) {
                span = finish_span(&mut tree,stack.pop().unwrap(),span);
            }
            if let Some(f) = stack.last_mut().filter(|f|f.0 == level) { f.1.push(span); }
            else {stack.push((level,vec![span]));}
            span = tree.len();
            tree.push(Span {first:i,stop:i+1,level:self.depth,children:Vec::new()});
        }
        while let Some(f)=stack.pop() {span = finish_span(&mut tree,f,span);}
        self.materialize(&tree,span,entries)
    }

    fn materialize(&self,tree:&[Span],i:usize,entries:&[Entry]) -> Hash {
        let n = &tree[i];
        if n.stop-n.first <= self.limit {
            return Bucket {base:self.base(&entries[n.first..n.stop]),tail:self.empty.tail}.seal(self.limit);
        }
        let mut values = [None;4];
        let mut mask = 0;
        for &j in &n.children {
            let s = self.slot(&entries[tree[j].first].0,n.level);
            assert!(values[s].is_none());
            values[s] = Some(self.materialize(tree,j,entries));
            mask |= 1 << s;
        }
        let v = self.vector(mask,mask,&values,&[]);
        self.branch(n.level,self.prefix(entries[n.first].0,n.level),Small::Empty,mask,v)
    }

    fn changed_leaf(&self,input:&mut impl Read,old:Option<Lower>,rows:&[Row]) -> LeafChange {
        let lower = old.unwrap_or(Lower {state:self.empty,full:None});
        if lower.state.tail.count+rows.len() < self.limit {
            assert!(lower.full.is_none());
            return LeafChange::Sealed(Bucket {base:lower.state.base,tail:extend(lower.state.tail,rows)}.seal(self.limit));
        }
        let empty = lower.state.base.count+lower.state.tail.count == 0;
        let mut data = lower.full.unwrap_or_else(|| {
            assert!(empty);
            Data {base:Vec::new(),tail:Vec::new()}
        });
        data.tail.extend_from_slice(rows);
        data.tail.sort_by_key(|v| v.0);
        let mut merged = Vec::new();
        let mut i = 0;
        for (key,h) in collapse(&data.tail) {
            while i < data.base.len() && data.base[i].0 < key {
                merged.push(data.base[i]); i += 1;
            }
            let next = if i < data.base.len() && data.base[i].0 == key {
                let (prior,next) = history::compact_update(input,None,h);
                assert_eq!(binding(prior.unwrap()),data.base[i].1);
                i += 1;
                next
            } else {history::Item::one(h)};
            merged.push((key,binding(next)));
        }
        merged.extend_from_slice(&data.base[i..]);
        LeafChange::Entries(merged)
    }

    fn lower(&self,input:&mut impl Read,old:Option<Lower>,rows:&[Row]) -> Hash {
        match self.changed_leaf(input,old,rows) {
            LeafChange::Sealed(root)=>root,
            LeafChange::Entries(entries)=>self.build(&entries),
        }
    }

    pub(super) fn balanced_leaf(&self,input:&mut impl Read,root:Hash,lo:Hash,hi:Option<Hash>,rows:&[Row])->Vec<(Hash,Hash)> {
        let old=match self.parse(input,0,[0;32]) {
            None=>{assert_eq!(root,hash(b"BALNONE1"));None},
            Some(node)=>{
                assert_eq!(node.root,root);
                let Body::Lower(data)=node.body else {panic!("expected balanced terminal")};
                Some(data)
            }
        };
        match self.changed_leaf(input,old,rows) {
            LeafChange::Sealed(h)=>vec![(lo,h)],
            LeafChange::Entries(entries)=>{
                assert!(entries.iter().all(|e|lo<=e.0 && hi.is_none_or(|stop|e.0<stop)));
                super::balanced::parts(entries.len(),self.limit).map(|range|{
                    let k=if range.start==0 {lo} else {entries[range.start].0};
                    let state=Bucket { base:self.base(&entries[range]),tail:self.empty.tail };
                    (k,state.seal(self.limit))
                }).collect()
            }
        }
    }

    fn update(&self,input:&mut impl Read,old:Option<Box<Node>>,first:usize,start:Hash,rows:&[Row]) -> Hash {
        assert!(!rows.is_empty());
        let low = rows.first().unwrap().0;
        let high = rows.last().unwrap().0;
        assert_eq!(self.prefix(low,first),start);
        assert_eq!(self.prefix(high,first),start);
        let Some(node) = old else {return self.lower(input,None,rows)};
        let Node {root,body} = *node;
        let upper = match body {
            Body::Lower(leaf) => return self.lower(input,Some(leaf),rows),
            Body::Upper(page) => page,
        };
        let a = low.min(upper.start);
        let b = high.max(upper.start);
        let level = upper.level.min(if a == b {self.depth} else {divergence(a,b,self.bits,self.depth)});
        assert!(level >= first);
        let base = self.prefix(a,level);
        let (mut table,prev,mut older) = if level == upper.level {
            (upper.table,Some(upper.vector),upper.rows.expect("missing mutable original buffer"))
        } else {
            let slot = self.slot(&upper.start,level);
            let mut children: [Option<Box<Node>>;4] = Default::default();
            children[slot] = Some(Box::new(Node {root,body:Body::Upper(upper)}));
            (Table {mask:1 << slot,allowed:None,children,siblings:Vec::new()},
             if self.direct {None} else {Some(Vector::Root(root))},Vec::new())
        };
        let combined = if self.direct || older.is_empty() {rows.to_vec()} else {
            // Old is bounded and sorted. Stable merge keeps its same-key segments before the incoming one.
            let mut merged = Vec::with_capacity(older.len()+rows.len());
            let (mut i,mut j) = (0,0);
            while i < older.len() && j < rows.len() {
                if older[i].0 <= rows[j].0 {merged.push(older[i]); i += 1;}
                else {merged.push(rows[j]); j += 1;}
            }
            merged.extend_from_slice(&older[i..]);
            merged.extend_from_slice(&rows[j..]);
            older.clear();
            merged
        };
        if !self.direct && combined.len() < 4 {
            assert!(table.allowed.is_none_or(|t| t == 0));
            assert!(combined.windows(2).all(|w| w[0].0 != w[1].0 || w[0].1.last < w[1].1.first));
            for child in table.children.iter().flatten() { unused(child); }
            return self.branch(level,base,Small::make(&combined),table.mask,prev.unwrap());
        }
        let send = if self.direct {combined} else {collapse(&combined)};
        let mut opens = 0;
        let mut values = [None;4];
        let mut i = 0;
        while i < send.len() {
            let s = self.slot(&send[i].0,level);
            let mut stop = i+1;
            while stop < send.len() && self.slot(&send[stop].0,level) == s {stop += 1;}
            assert!(opens & (1 << s) == 0 && table.allowed.is_none_or(|m|m & (1 << s) != 0));
            opens |= 1 << s;
            let before = table.children[s].take();
            assert_eq!(before.is_some(),table.mask & (1 << s) != 0);
            values[s] = Some(self.update(input,before,level+1,self.prefix(send[i].0,level+1),&send[i..stop]));
            i = stop;
        }
        if let Some(permitted)=table.allowed {
            assert_eq!(permitted,opens);
        } else {
            for (s,child) in table.children.iter().enumerate() {
                if let Some(child)=child {unused(child); values[s]=Some(child.root);}
            }
        }
        let mask = table.mask | opens;
        if !self.direct && mask.count_ones() == 1 {return values[mask.trailing_zeros() as usize].unwrap();}
        let touched = if table.allowed.is_none() {mask} else {opens};
        let v = self.vector(table.mask,touched,&values,&table.siblings);
        self.branch(level,base,Small::Empty,mask,v)
    }
}

fn unused(node:&Node) {
    if let Body::Upper(p)=&node.body {
        assert_eq!(p.table.allowed,Some(0));
        assert!(p.size < 2 || p.rows.is_none());
    } else {panic!("unexpected unused terminal opening");}
}

pub(super) fn apply(input:&mut impl Read,root:Hash,rows:&[Row],direct:bool) -> Hash {
    if rows.is_empty() {return root;}
    let p = Params::new(direct);
    let old = p.parse(input,0,[0;32]);
    assert_eq!(old.as_ref().map_or(p.hashes.nil,|n| n.root),root);
    let mut sorted = rows.to_vec();
    sorted.sort_unstable_by_key(|v|v.0);
    assert!(sorted.windows(2).all(|v|v[0].0 < v[1].0));
    p.update(input,old,0,[0;32],&sorted)
}
