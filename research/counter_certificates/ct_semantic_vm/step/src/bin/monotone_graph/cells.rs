use super::{
    h,
    index::{hash, Hash},
    Input,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    ordinal: u64,
    born: u64,
    key: Option<Hash>,
    next: Option<Hash>,
    rank: u64,
    last: Option<(u64, Hash)>,
    chain: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    row: Row,
    creator: u64,
    spender: u64,
    death: u64,
}

impl Resource {
    pub fn ordinal(&self) -> u64 {
        self.row.ordinal
    }
    pub fn live_at_entry(&self, end: u64) -> bool {
        self.spender == 0 && self.row.born <= end
    }
    pub fn wire(&self) -> Vec<u8> {
        let r = &self.row;
        let mut out = vec![b'R'];
        out.extend(r.ordinal.to_be_bytes());
        out.extend(r.born.to_be_bytes());
        for key in [r.key, r.next] {
            out.push(u8::from(key.is_some()));
            if let Some(k) = key {
                out.extend(k);
            }
        }
        out.extend(r.rank.to_be_bytes());
        if let Some((pos, leaf)) = r.last {
            out.extend(pos.to_be_bytes());
            out.extend(leaf);
        }
        out.extend(r.chain);
        for n in [self.creator, self.spender, self.death] {
            out.extend(n.to_be_bytes());
        }
        out
    }
    pub fn retire(
        &mut self,
        rules: &Rules,
        first: u64,
        event: u64,
        end: u64,
        key: Hash,
        pos: u64,
        leaf: Hash,
    ) -> Vec<Resource> {
        assert!(self.spender == 0 && self.creator < event);
        let rows = rules.replace(&self.row, first, end, key, pos, leaf);
        self.spender = event;
        self.death = end;
        rows.into_iter()
            .map(|row| Resource {
                row,
                creator: event,
                spender: 0,
                death: 0,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    frame: u64,
    end: u64,
    old: u64,
    first: u64,
    count: u8,
    key: Hash,
    pos: u64,
    leaf: Hash,
    tape: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub size: u64,
    pub events: u64,
    pub rows: u64,
    pub raw: Hash,
    pub vm: Hash,
    pub journal: Hash,
    pub tape: Hash,
}

impl Cut {
    pub fn wire(&self) -> Vec<u8> {
        let mut out = vec![b'C'];
        for i in [self.size, self.events, self.rows] {
            out.extend_from_slice(&i.to_be_bytes());
        }
        for d in [&self.raw, &self.vm, &self.journal, &self.tape] {
            out.extend_from_slice(d);
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Row(Resource),
    Event(Event),
    Cut(Cut),
}
pub type Opened = BTreeMap<u64, (Option<Body>, Option<Body>)>;

fn key(r: &mut Input<'_>) -> Option<Hash> {
    match r.byte() {
        0 => None,
        1 => Some(r.hash()),
        _ => panic!("invalid optional key"),
    }
}

impl Body {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let mut r = Input(bytes);
        let result = match r.byte() {
            b'R' => {
                let ordinal = r.u64();
                let born = r.u64();
                let name = key(&mut r);
                let next = key(&mut r);
                if let (Some(a), Some(b)) = (name, next) {
                    assert!(a < b);
                }
                let rank = r.u64();
                let last = name.map(|_| (r.u64(), r.hash()));
                assert!(match last {
                    Some((t, _)) => rank > 0 && t < born,
                    None => rank == 0,
                });
                let row = Row {
                    ordinal,
                    born,
                    key: name,
                    next,
                    rank,
                    last,
                    chain: r.hash(),
                };
                let resource = Resource {
                    row,
                    creator: r.u64(),
                    spender: r.u64(),
                    death: r.u64(),
                };
                assert_eq!(resource.spender == 0, resource.death == 0);
                assert!(resource.spender == 0 || born <= resource.death);
                Self::Row(resource)
            }
            b'E' => {
                let e = Event {
                    frame: r.u64(),
                    end: r.u64(),
                    old: r.u64(),
                    first: r.u64(),
                    count: r.byte(),
                    key: r.hash(),
                    pos: r.u64(),
                    leaf: r.hash(),
                    tape: r.hash(),
                };
                assert!(e.frame > 0 && e.old < e.first && (1..=2).contains(&e.count));
                Self::Event(e)
            }
            b'C' => Self::Cut(Cut {
                size: r.u64(),
                events: r.u64(),
                rows: r.u64(),
                raw: r.hash(),
                vm: r.hash(),
                journal: r.hash(),
                tape: r.hash(),
            }),
            _ => panic!("unknown graph cell"),
        };
        r.done();
        Some(result)
    }
}

pub struct Rules {
    pub scope: Hash,
    pub initial: Hash,
    pub bits: u8,
    pub stride: u64,
}

impl Rules {
    pub fn new(scope: Hash, initial: Hash, bits: u8) -> Self {
        assert!((1..=60).contains(&bits));
        Self {
            scope,
            initial,
            bits,
            stride: 1u64 << bits,
        }
    }
    pub fn addr(&self, kind: u64, i: u64) -> u64 {
        assert!(i < self.stride && kind < 3);
        kind * self.stride + i
    }
    pub fn genesis(&self) -> Cut {
        Cut {
            size: 0,
            events: 0,
            rows: 1,
            raw: hash(&[]),
            vm: self.initial,
            journal: [0; 32],
            tape: h(b"MGstart0", &[&self.scope]),
        }
    }
    fn sentinel(&self) -> Row {
        Row {
            ordinal: 0,
            born: 0,
            key: None,
            next: None,
            rank: 0,
            last: None,
            chain: h(b"MGsent01", &[&self.scope]),
        }
    }
    pub fn genesis_row_wire(&self) -> Vec<u8> {
        let mut out = vec![b'R'];
        out.extend_from_slice(&[0; 26]); // ordinal, birth, two absent keys, rank
        out.extend_from_slice(&self.sentinel().chain);
        out.extend_from_slice(&[0; 24]);
        out
    }
    pub fn seed(&self, f: u64, old: &Cut, new: &Cut) -> Hash {
        h(
            b"MGframe1",
            &[
                &self.scope,
                &old.tape,
                &f.to_be_bytes(),
                &old.size.to_be_bytes(),
                &new.size.to_be_bytes(),
                &old.vm,
                &new.vm,
                &new.raw,
                &new.journal,
            ],
        )
    }
    fn cut<'a>(&self, cells: &'a Opened, i: u64) -> &'a Cut {
        match &cells[&self.addr(2, i)].1 {
            Some(Body::Cut(c)) => c,
            _ => panic!("cut missing"),
        }
    }
    fn row<'a>(&self, cells: &'a Opened, i: u64) -> &'a Resource {
        match &cells[&self.addr(0, i)].1 {
            Some(Body::Row(c)) => c,
            _ => panic!("row missing"),
        }
    }
    fn event<'a>(&self, cells: &'a Opened, i: u64) -> &'a Event {
        match &cells[&self.addr(1, i)].1 {
            Some(Body::Event(c)) => c,
            _ => panic!("event missing"),
        }
    }
    fn replace(&self, r: &Row, first: u64, end: u64, key: Hash, pos: u64, leaf: Hash) -> Vec<Row> {
        assert!(r.ordinal < first && r.born <= end && pos < end);
        let same = r.key == Some(key);
        assert!(same || (r.key.is_none_or(|k| k < key) && r.next.is_none_or(|k| key < k)));
        assert!(!same || r.last.unwrap().0 < pos);
        let rank = if same {
            r.rank.checked_add(1).unwrap()
        } else {
            1
        };
        let start = if same {
            r.chain
        } else {
            h(b"MGkey001", &[&self.scope, &key])
        };
        let chain = h(
            b"MGchain1",
            &[
                &self.scope,
                &key,
                &rank.to_be_bytes(),
                &pos.to_be_bytes(),
                &leaf,
                &start,
            ],
        );
        let mut rows = Vec::with_capacity(if same { 1 } else { 2 });
        if !same {
            rows.push(Row {
                ordinal: first,
                born: end,
                next: Some(key),
                ..r.clone()
            });
        }
        rows.push(Row {
            ordinal: first.checked_add(u64::from(!same)).unwrap(),
            born: end,
            key: Some(key),
            next: r.next,
            rank,
            last: Some((pos, leaf)),
            chain,
        });
        rows
    }
    pub fn check(&self, cells: &Opened, addr: u64, needed: &mut BTreeSet<u64>) {
        let (old, new) = &cells[&addr];
        let i = addr % self.stride;
        if let Some(before) = old {
            match (before, new) {
                (Body::Row(a), Some(Body::Row(b))) => {
                    assert!(
                        a.row == b.row
                            && a.creator == b.creator
                            && a.spender == 0
                            && b.spender != 0
                    );
                }
                _ => panic!("nonmonotone change"),
            }
        }
        needed.insert(addr);
        match new.as_ref().unwrap() {
            Body::Row(r) => {
                assert_eq!(self.addr(0, i), addr);
                assert_eq!(r.row.ordinal, i);
                if i == 0 {
                    assert!(r.row == self.sentinel() && r.creator == 0);
                } else {
                    assert!(r.creator > 0);
                    needed.insert(self.addr(1, r.creator));
                    let e = self.event(cells, r.creator);
                    assert!(
                        e.first <= i
                            && i < e.first.checked_add(u64::from(e.count)).unwrap()
                            && r.row.born == e.end
                    );
                }
                if r.spender > 0 {
                    needed.insert(self.addr(1, r.spender));
                    let e = self.event(cells, r.spender);
                    assert!(e.old == i && e.end == r.death && r.spender > r.creator);
                }
            }
            Body::Event(e) => {
                assert!(
                    self.addr(1, i) == addr
                        && i > 0
                        && e.first.checked_add(u64::from(e.count)).unwrap() <= self.stride
                );
                needed.extend([
                    self.addr(2, e.frame - 1),
                    self.addr(2, e.frame),
                    self.addr(0, e.old),
                ]);
                if i > 1 {
                    needed.insert(self.addr(1, i - 1));
                }
                let earlier = self.cut(cells, e.frame - 1);
                let later = self.cut(cells, e.frame);
                assert!(
                    earlier.events < i
                        && i <= later.events
                        && earlier.size <= e.pos
                        && e.pos < e.end
                        && e.end == later.size
                );
                let prior_tape = if i == earlier.events + 1 {
                    assert_eq!(e.first, earlier.rows);
                    self.seed(e.frame, earlier, later)
                } else {
                    let prev = self.event(cells, i - 1);
                    assert!(
                        prev.frame == e.frame
                            && e.first == prev.first.checked_add(u64::from(prev.count)).unwrap()
                    );
                    prev.tape
                };
                assert_eq!(e.tape, emit(&prior_tape, &e.key, e.pos, &e.leaf));
                let prior = self.row(cells, e.old);
                let r = &prior.row;
                assert!(
                    r.ordinal == e.old
                        && (prior.spender, prior.death) == (i, e.end)
                        && prior.creator < i
                        && r.born <= e.end
                );
                let rows = self.replace(r, e.first, e.end, e.key, e.pos, e.leaf);
                assert_eq!(rows.len(), usize::from(e.count));
                for row in rows {
                    needed.insert(self.addr(0, row.ordinal));
                    let actual = self.row(cells, row.ordinal);
                    assert_eq!(actual.creator, i);
                    assert_eq!(actual.row, row);
                }
            }
            Body::Cut(c) => {
                assert!(
                    self.addr(2, i) == addr
                        && c.rows > 0
                        && c.rows <= self.stride
                        && c.events < self.stride
                );
                if c.events > 0 {
                    needed.insert(self.addr(1, c.events));
                }
                if i == 0 {
                    assert_eq!(*c, self.genesis());
                    return;
                }
                needed.insert(self.addr(2, i - 1));
                let prev = self.cut(cells, i - 1);
                assert!(prev.size < c.size && prev.events <= c.events);
                let tape = if prev.events == c.events {
                    assert_eq!(prev.rows, c.rows);
                    self.seed(i, prev, c)
                } else {
                    let e = self.event(cells, c.events);
                    assert!(
                        e.frame == i
                            && e.end == c.size
                            && e.first.checked_add(u64::from(e.count)).unwrap() == c.rows
                    );
                    e.tape
                };
                assert_eq!(c.tape, h(b"MGclose1", &[&tape]));
            }
        }
    }
}

pub fn emit(previous: &Hash, key: &Hash, pos: u64, leaf: &Hash) -> Hash {
    h(b"MGemit01", &[previous, key, &pos.to_be_bytes(), leaf])
}
