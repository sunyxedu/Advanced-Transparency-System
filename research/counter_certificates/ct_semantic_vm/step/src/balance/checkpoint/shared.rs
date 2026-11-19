use super::{history::{self, Item}, routing::{self, Constants, Descriptor, Small}, Row};
use crate::{balance::compact::{divergence,prefix}, index::Hash, read};
use std::io::Read;

type Link = Option<usize>;
const DEPTH: usize = 128;

struct Table {
    initial: u8,
    mask: u8,
    allowed: u8,
    used: u8,
    children: [Link;4],
    boundary: Vec<Hash>,
    cached: Option<Hash>,
}

struct Page {
    level: usize,
    start: Hash,
    rows: Option<Vec<Row>>,
    must_admit: Option<bool>,
    admitted: bool,
    table: Table,
}

enum Body { Tip(Hash,Item), Page(Page) }
struct Node { body: Body, cached: Option<Hash>, seen: bool }
struct Arena<'a> { nodes: Vec<Node>, c: &'a Constants }

pub(super) fn project(part: u8, touched: u8, values: &[Option<Hash>;4], siblings: &mut impl Iterator<Item=Hash>) -> Option<Hash> {
    if part & touched == 0 {return Some(siblings.next().unwrap());}
    if part.count_ones() == 1 {return values[part.trailing_zeros() as usize];}
    let low = part.trailing_zeros();
    let high = part.ilog2();
    let bit = (high ^ low).ilog2();
    let split = (1u8 << ((high >> bit) << bit))-1;
    let left = project(part & split,touched,values,siblings);
    let right = project(part & !split,touched,values,siblings);
    routing::combine(left,right)
}

impl Table {
    fn value(&self, children: &[Option<Hash>;4], empty: Hash) -> Hash {
        if self.mask == 0 {return empty;}
        let touched = self.allowed;
        assert!(touched > 0);
        let mut hidden = self.boundary.iter().copied();
        let root = project(self.initial|touched,touched,children,&mut hidden);
        assert!(hidden.next().is_none());
        root.unwrap_or(empty)
    }
}

impl Arena<'_> {
    fn add(&mut self, body: Body, cached: Option<Hash>) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node {body,cached,seen:false});
        id
    }

    fn parse(&mut self, input: &mut impl Read, first: usize, at: Hash) -> Link {
        match read::<1>(input)[0] {
            0 => None,
            1 => {
                let key = read(input);
                assert_eq!(prefix(key,2,first,DEPTH),at);
                let item = history::compact_item(input);
                let root = Descriptor::Tip(key,item).seal(self.c);
                Some(self.add(Body::Tip(key,item),Some(root)))
            }
            2 => {
                let level = usize::from(read::<1>(input)[0]);
                assert!((first..DEPTH).contains(&level));
                let start = routing::read_prefix(input,level);
                assert_eq!(prefix(start,2,first,DEPTH),at);
                let mask = read::<1>(input)[0];
                assert!(mask < 16);
                let code = read::<1>(input)[0];
                let n = code & 127;
                assert!(n < 4);
                let (rows, local, must_admit) = if code & 128 != 0 {
                    assert!(n >= 2);
                    let mut bytes = [0;4];
                    input.read_exact(&mut bytes[4-usize::from(n)..]).unwrap();
                    (None,Small::Array {size:n,tags:u32::from_be_bytes(bytes),root:read(input)},Some(false))
                } else {
                    let values: Vec<_> = (0..n).map(|_|routing::read_row(input)).collect();
                    let buf = Small::make(&values);
                    (Some(values),buf,(n >= 2).then_some(true))
                };
                let allowed = read::<1>(input)[0];
                assert!(allowed < 16);
                let mut table = Table {initial:mask,mask,allowed,used:0,children:[None;4],
                                       boundary:Vec::new(),cached:None};
                let vec_root = if allowed == 0 {
                    if mask == 0 {self.c.empty} else {read(input)}
                } else {
                    let mut values = [None;4];
                    for (s,h) in values.iter_mut().enumerate() {
                        if mask & allowed & (1 << s) == 0 {continue;}
                        let mut child_prefix = start;
                        child_prefix[level/4] |= (s as u8) << (6-2*(level%4));
                        let id = self.parse(input,level+1,child_prefix).unwrap();
                        table.children[s] = Some(id);
                        *h = self.nodes[id].cached;
                    }
                    let siblings = read::<1>(input)[0];
                    assert!(siblings <= 3);
                    table.boundary = (0..siblings).map(|_|read(input)).collect();
                    // With an empty old bitmap, all old values are absent and there are no siblings.
                    if mask == 0 { assert!(table.boundary.is_empty()); }
                    table.value(&values,self.c.empty)
                };
                table.cached = Some(vec_root);
                let root = Descriptor::Page {level,start,buffer:local,mask,children:vec_root}.seal(self.c);
                Some(self.add(Body::Page(Page {level,start,rows,must_admit,admitted:false,table}),Some(root)))
            }
            _ => panic!("unknown shared spatial cut"),
        }
    }

    fn page(&self,id:usize) -> &Page {
        match &self.nodes[id].body {Body::Page(p) => p, _ => panic!("expected page")}
    }

    fn page_mut(&mut self,id:usize) -> &mut Page {
        match &mut self.nodes[id].body {Body::Page(p) => p, _ => panic!("expected page")}
    }

    fn update(&mut self,input:&mut impl Read,old:Link,first:usize,at:Hash,rows:&[Row]) -> usize {
        let mut low = rows[0].0;
        let mut high = low;
        let (mut old_level, mut occupant) = (DEPTH,None);
        if let Some(id) = old {
            self.nodes[id].seen = true;
            occupant = Some(match &self.nodes[id].body {
                Body::Tip(k,_) => *k,
                Body::Page(p) => {old_level=p.level; p.start}
            });
        }
        for key in rows.iter().map(|v| v.0).chain(occupant) {
            assert_eq!(prefix(key,2,first,DEPTH),at);
            low = low.min(key);
            high = high.max(key);
        }
        let level = old_level.min(if low == high {DEPTH} else {divergence(low,high,2,DEPTH)});
        assert!(level >= first);
        if level == DEPTH {
            let mut item = old.map(|id| match self.nodes[id].body {
                Body::Tip(k,h) => {assert_eq!(k,low); h}, _ => panic!("wrong old tip")
            });
            for &(_,h) in rows {item = Some(history::compact_update(input,Some(item),h).1);}
            let body = Body::Tip(low,item.unwrap());
            return if let Some(id)=old {
                self.nodes[id].body = body;
                self.nodes[id].cached = None;
                id
            } else {self.add(body,None)};
        }
        let start = prefix(low,2,level,DEPTH);
        let id = if old_level == level {
            old.unwrap()
        } else {
            let mut table = Table {initial:0,mask:0,allowed:15,used:0,children:[None;4],
                                   boundary:Vec::new(),cached:Some(self.c.empty)};
            if let Some(point)=occupant {
                let s = routing::slot(&point,level);
                table.mask = 1 << s;
                table.children[s] = old;
                table.cached = None;
            }
            self.add(Body::Page(Page {level,start,rows:Some(Vec::new()),
                                      must_admit:None,admitted:false,table}),None)
        };
        self.nodes[id].cached = None;
        let p = self.page_mut(id);
        p.admitted = true;
        let mut contents = p.rows.take().expect("opaque shared buffer");
        let previous = contents.len();
        contents.extend_from_slice(rows);
        if contents.len() < 4 {
            for i in previous..contents.len() {
                if let Some(last) = contents[..i].iter().rev().find(|v| v.0 == contents[i].0) {
                    assert!(last.1.last < contents[i].1.first);
                }
            }
            self.page_mut(id).rows = Some(contents);
            return id;
        }
        for (slot,group) in routing::buckets(level,&contents[..4]) {
            let bit = 1 << slot;
            let table = &mut self.page_mut(id).table;
            assert!(table.allowed & bit != 0);
            table.used |= bit;
            let child = table.children[slot];
            let next = self.update(input,child,level+1,prefix(group[0].0,2,level+1,DEPTH),&group);
            let table = &mut self.page_mut(id).table;
            table.children[slot] = Some(next);
            table.mask |= bit;
            table.cached = None;
        }
        let p = self.page_mut(id);
        p.rows = Some(contents.split_off(4));
        if p.rows.as_ref().unwrap().is_empty() && p.table.mask.count_ones() == 1 {
            p.table.children[p.table.mask.trailing_zeros() as usize].unwrap()
        } else {id}
    }

    fn seal(&mut self,id:usize) -> Hash {
        if let Some(h)=self.nodes[id].cached {return h;}
        let descriptor = match &self.nodes[id].body {
            Body::Tip(key,item) => Descriptor::Tip(*key,*item),
            Body::Page(p) => {
                let (level,start,mask) = (p.level,p.start,p.table.mask);
                let buffer = Small::make(p.rows.as_ref().unwrap());
                let children = if let Some(h) = p.table.cached {h} else {
                    let links = p.table.children;
                    let mut values = [None;4];
                    for (i,v) in links.into_iter().enumerate() {values[i] = v.map(|index|self.seal(index));}
                    self.page(id).table.value(&values,self.c.empty)
                };
                Descriptor::Page {level,start,buffer,mask,children}
            }
        };
        let result = descriptor.seal(self.c);
        self.nodes[id].cached = Some(result);
        result
    }
}

pub(super) fn apply(input:&mut impl Read,previous:Hash,rows:&[Row],c:&Constants) -> Hash {
    if rows.is_empty() {return previous;}
    let mut arena = Arena {nodes:Vec::new(),c};
    let mut top = arena.parse(input,0,[0;32]);
    assert_eq!(top.map_or(c.nil,|i| arena.nodes[i].cached.unwrap()),previous);
    let originals = arena.nodes.len();
    for part in rows.chunks(4) { top = Some(arena.update(input,top,0,[0;32],part)); }
    for n in &arena.nodes[..originals] {
        assert!(n.seen);
        if let Body::Page(p)=&n.body {
            assert_eq!(p.table.allowed,p.table.used);
            assert!(p.must_admit.is_none_or(|expected| expected == p.admitted));
        }
    }
    arena.seal(top.unwrap())
}
