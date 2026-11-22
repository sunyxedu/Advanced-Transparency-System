//! Graft the original authenticated posting groups into an alphabetic directory, without their leaves.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::BTreeMap;
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct Posting {
    first: u64,
    last: u64,
    count: u64,
    root: Hash,
}

impl Posting {
    fn decode(r: &mut Input) -> Self {
        let tag = r.byte();
        let first = r.u64();
        let (last, count) = match tag {
            0 => (first, 1),
            1 => {
                let last = r.u64();
                let count = r.u64();
                assert!(first < last && count >= 2 && count - 1 <= last - first);
                (last, count)
            }
            _ => panic!("invalid source group"),
        };
        Self { first, last, count, root: r.hash() }
    }

    fn encode(self) -> [u8; 56] {
        let mut buf = [0; 56];
        buf[..8].copy_from_slice(&self.first.to_be_bytes());
        buf[8..16].copy_from_slice(&self.last.to_be_bytes());
        buf[16..24].copy_from_slice(&self.count.to_be_bytes());
        buf[24..].copy_from_slice(&self.root);
        buf
    }

    fn join(left: Self, right: Self) -> Self {
        assert!(left.last < right.first);
        Self {
            first: left.first, last: right.last,
            count: left.count.checked_add(right.count).unwrap(),
            root: h(b"NPJOIN01", &[&left.encode(), &right.encode()]),
        }
    }
}

struct Slots<T>(Vec<(u32, T)>);

impl<T> Default for Slots<T> {
    fn default() -> Self { Self(Vec::new()) }
}

impl<T: Copy> Slots<T> {
    fn push(&mut self, mut height: u32, mut node: T, join: fn(T,T)->T) {
        while self.0.last().is_some_and(|(h, _)| *h == height) {
            node = join(self.0.pop().unwrap().1,node);
            height += 1;
        }
        assert!(self.0.last().is_none_or(|(h, _)| *h > height));
        self.0.push((height,node));
    }

    fn append(&mut self, height: u32, node: T, join: fn(T,T)->T) {
        let mut suffix = None;
        while self.0.last().is_some_and(|(h, _)| *h < height) {
            let left = self.0.pop().unwrap().1;
            suffix = Some(suffix.map_or(left, |right| join(left,right)));
        }
        if let Some(tail) = suffix {
            self.push(height,tail,join);
        }
        self.push(height,node,join);
    }

    fn root(self, join: fn(T,T)->T) -> Option<T> {
        self.0.into_iter().rev().map(|(_,p)| p).reduce(|right,left| join(left,right))
    }
}

type Group = (Posting, u32);
fn graft(a: Group, b: Group) -> Group {
    (Posting::join(a.0,b.0),a.1.max(b.1)+1)
}

type KeyTree = (u64, Hash);
fn key_branch(a: KeyTree, b: KeyTree) -> KeyTree {
    (a.0.checked_add(b.0).unwrap(), h(b"ASbranch", &[&a.0.to_be_bytes(),&a.1,&b.0.to_be_bytes(),&b.1]))
}

fn push_raw(peaks: &mut Vec<(u32, Hash)>, mut height: u32, mut value: Hash) {
    while peaks.last().is_some_and(|(h, _)| *h == height) {
        value = h(&[1], &[&peaks.pop().unwrap().1, &value]);
        height += 1;
    }
    assert!(peaks.last().is_none_or(|(h, _)| *h > height));
    peaks.push((height,value));
}

fn root(peaks: Vec<(u32, Hash)>) -> Hash {
    peaks.into_iter().rev().map(|(_,p)| p).reduce(|right,left| h(&[1], &[&left,&right])).unwrap_or_else(|| hash(b""))
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    let version = match r.take(8) {
        b"ASinput1" => 1, b"ASinput2" => 2, b"ASinput3" => 3, b"ARinput1" => 4,
        _ => panic!("invalid source version"),
    };
    let policy = r.hash();
    let range=version==4;
    let claims = if range {0} else {let amount=r.byte(); assert!((1..=2).contains(&amount)); amount};
    let mut certified = Vec::new();
    for _ in 0..claims {
        let image = r.hash();
        let journal = r.field();
        env::verify(Digest::from(image), journal).unwrap();
        certified.extend(image);
        certified.extend(hash(journal));
    }
    let first=if range {r.u32()} else {0};
    let first_size=if range {r.u64()} else {0};
    let first_chain=if range {r.hash()} else {hash(b"CPCHAIN0")};
    if range {
        assert_eq!(first==0,first_size==0);
        assert!(u64::from(first)<=first_size);
        if first==0 {assert_eq!(first_chain,hash(b"CPCHAIN0"));}
    }
    let epochs = r.u32();
    assert!(!range || (epochs>0 && first.checked_add(epochs).is_some()));
    let mut size = first_size;
    let mut raw = Vec::new();
    let mut groups = BTreeMap::<Hash,Slots<Group>>::new();
    let mut chain = first_chain;
    for _ in 0..epochs {
        let base = size;
        let len = r.u32();
        let terms = r.u32();
        assert!((1..=1<<20).contains(&len));
        let end = base.checked_add(u64::from(len)).unwrap();
        let forest=if range {
            size=end;
            r.hash()
        } else {
            let mut tiles = Vec::new();
            while size < end {
                let height = (end-size).ilog2().min(size.trailing_zeros());
                let value = r.hash();
                tiles.extend(value);
                push_raw(&mut raw,height,value);
                size += 1u64<<height;
            }
            h(b"CPRAWS01", &[&((tiles.len()/32) as u32).to_be_bytes(),&tiles])
        };
        let start=r.0;
        for _ in 0..terms {
            let key = r.hash();
            let v=Posting::decode(&mut r);
            assert!(base<=v.first && v.last<end);
            let height = u64::BITS - (v.count - 1).leading_zeros();
            groups.entry(key).or_default().append(height,(v,height),graft);
        }
        let items=&start[..start.len()-r.0.len()];
        let names=h(b"CPGRPS01", &[&terms.to_be_bytes(),items]);
        chain=h(b"CPCHAIN1", &[&chain,b"CPSRC001",&policy,&base.to_be_bytes(),&u64::from(len).to_be_bytes(),
                              &terms.to_be_bytes(),&forest,&names]);
    }
    let keys=groups.len() as u64;
    let mut dictionary=Vec::new();
    let mut weighted_keys=Slots::default();
    let mut layouts=Vec::new();
    for (key,history) in groups {
        let (posting,height)=history.root(graft).unwrap();
        let leaf=h(&[0], &[b"ASentry1",&key,&posting.encode()]);
        push_raw(&mut dictionary,0,leaf);
        if version>=2 {
            weighted_keys.append(height,(1,leaf),key_branch);
        }
        if version==3 {
            layouts.push((layouts.len() as u64,1u64,leaf));
        }
    }
    if range {
        r.done();
        let mut journal=b"ARclaim1".to_vec();
        journal.extend(policy);
        journal.extend(first.to_be_bytes()); journal.extend(first_size.to_be_bytes()); journal.extend(first_chain);
        journal.extend((first+epochs).to_be_bytes()); journal.extend(size.to_be_bytes()); journal.extend(chain);
        journal.extend(keys.to_be_bytes()); journal.extend(root(dictionary));
        journal.extend(weighted_keys.root(key_branch).map_or_else(|| hash(b""),|(_,h)|h));
        env::commit_slice(&journal);
        return;
    }
    let mut journal=(match version {1=>b"ASclaim1",2=>b"ASclaim2",_=>b"ASclaim3"}).to_vec();
    journal.extend(policy);
    journal.extend(size.to_be_bytes());
    journal.extend(epochs.to_be_bytes());
    journal.extend(chain);
    journal.extend(root(raw));
    journal.extend(keys.to_be_bytes());
    journal.extend(root(dictionary));
    if version>=2 {
        journal.extend(weighted_keys.root(key_branch).map_or_else(|| hash(b""),|(_,h)|h));
    }
    if version==3 {
        let joins=r.u32();
        for _ in 0..joins {
            let (start,n,a)=layouts[r.u32() as usize];
            let (next,m,b)=layouts[r.u32() as usize];
            assert_eq!(start.checked_add(n),Some(next));
            let (size,h)=key_branch((n,a),(m,b));
            layouts.push((start,size,h));
        }
        let count=r.u32();
        assert!(count>0);
        let mut catalogue=Vec::new();
        for _ in 0..count {
            let id=r.u32();
            let value=if keys==0 {
                assert_eq!(id,u32::MAX);
                hash(b"")
            } else {
                let (start,size,h)=layouts[id as usize];
                assert_eq!((start,size),(0,keys));
                h
            };
            push_raw(&mut catalogue,0,h(&[0], &[b"ASlayout",&value]));
        }
        journal.extend(count.to_be_bytes());
        journal.extend(root(catalogue));
    }
    r.done();
    journal.push(claims);
    journal.extend(certified);
    env::commit_slice(&journal);
}
