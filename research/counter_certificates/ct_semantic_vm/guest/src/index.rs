#[cfg(not(feature="stack-sha"))]
use risc0_zkvm::sha::{Impl, Sha256};

pub type Hash = [u8;32];

#[cfg(not(feature="stack-sha"))]
pub fn hash(bytes: &[u8]) -> Hash {
    Impl::hash_bytes(bytes).as_bytes().try_into().unwrap()
}

#[cfg(feature="stack-sha")]
mod streaming {include!(concat!(env!("CARGO_MANIFEST_DIR"),"/../guest/src/class_sha.rs"));}
#[cfg(feature="stack-sha")]
pub use streaming::hash;

fn join(left: Hash, right: Hash) -> Hash {
    let mut message = [0u8;65];
    message[0] = 1;
    message[1..33].copy_from_slice(&left);
    message[33..].copy_from_slice(&right);
    hash(&message)
}

#[derive(Default)]
pub struct Frontier {
    peaks: Vec<Hash>,
    count: u64,
}

impl Frontier {
    pub fn append(&mut self, mut node: Hash) {
        for _ in 0..self.count.trailing_ones() {
            node = join(self.peaks.pop().unwrap(), node);
        }
        self.peaks.push(node);
        self.count += 1;
    }

    pub fn root(&self) -> Hash {
        let mut descending = self.peaks.iter().rev().copied();
        match descending.next() {
            None => hash(&[]),
            Some(last) => descending.fold(last, |suffix, left| join(left,suffix)),
        }
    }
}

pub struct Occurrence {
    pub key: Vec<u8>,
    pub position: u64,
    pub raw_leaf: Hash,
}

pub fn valid_key(key: &[u8]) -> bool {
    (1..=1024).contains(&key.len()) && key.iter().all(|b| (0x21..=0x7e).contains(b))
}

pub(crate) fn ordered(events: &[Occurrence]) -> Vec<usize> {
    let max_len = events.iter().map(|e| e.key.len()).max().unwrap_or(0);
    let mut lengths = vec![Vec::new();max_len+1];
    for (i,e) in events.iter().enumerate() {
        lengths[e.key.len()].push(i);
    }
    let mut active = Vec::with_capacity(events.len());
    let mut sorted = Vec::with_capacity(events.len());
    for byte in (0..max_len).rev() {
        // New strings of length byte+1 have an empty suffix, preceding all
        // longer strings with the same byte. Both streams retain stable ties.
        let handles = lengths[byte+1].iter().chain(active.iter()).copied();
        let mut starts = [0usize;94];
        for h in handles.clone() {
            starts[(events[h].key[byte]-0x21) as usize] += 1;
        }
        let mut total = 0;
        for count in &mut starts {
            let next = total+*count;
            *count = total;
            total = next;
        }
        sorted.resize(total,0);
        for h in handles {
            let bucket = &mut starts[(events[h].key[byte]-0x21) as usize];
            sorted[*bucket] = h;
            *bucket += 1;
        }
        std::mem::swap(&mut active,&mut sorted);
    }
    active
}

fn varint(mut value: u32, dst: &mut Vec<u8>) {
    while value >= 128 {
        dst.push((value as u8 & 127)|128);
        value >>= 7;
    }
    dst.push(value as u8);
}

fn map_leaf(key: &[u8], value: Hash) -> Hash {
    let mut bytes = Vec::with_capacity(key.len()+36);
    bytes.push(0);
    varint(key.len() as u32,&mut bytes);
    bytes.extend_from_slice(key);
    bytes.push(32);
    bytes.extend_from_slice(&value);
    hash(&bytes)
}

fn branch(bit: u32, left: Hash, right: Hash) -> Hash {
    let mut bytes = Vec::with_capacity(68);
    bytes.push(1);
    varint(bit,&mut bytes);
    bytes.extend_from_slice(&left);
    bytes.extend_from_slice(&right);
    hash(&bytes)
}

#[derive(Clone,Copy)]
pub struct Roots {
    pub native: Hash,
    pub payload: Hash,
}
impl Roots {
    fn merge(bit: u32, left: Self, right: Self) -> Self {
        Self {native:branch(bit,left.native,right.native),payload:branch(bit,left.payload,right.payload)}
    }
}

fn split_bit(a: &[u8], b: &[u8]) -> u32 {
    assert!(a<b);
    // The first unequal byte is inside the strings or compares the first
    // string's zero terminator to a nonzero printable byte of the second.
    let i = a.iter().zip(b).position(|(x,y)| x!=y).unwrap_or(a.len());
    let different = a.get(i).copied().unwrap_or(0) ^ b[i];
    i as u32*8 + different.leading_zeros()
}

pub fn maps(events: &[Occurrence]) -> Roots {
    let order = ordered(events);
    if order.is_empty() { return Roots{native:hash(&[]),payload:hash(&[])}; }
    let mut stack: Vec<(u32,Roots)> = Vec::new();
    let mut prior: Option<(&[u8],Roots)> = None;
    let mut at = 0;
    while at<order.len() {
        let key = &events[order[at]].key;
        if let Some((previous,mut left)) = prior {
            let split = split_bit(previous,key);
            while stack.last().is_some_and(|&(bit,_)| bit>split) {
                let (bit,first) = stack.pop().unwrap();
                left = Roots::merge(bit,first,left);
            }
            assert!(stack.last().is_none_or(|&(bit,_)| bit<split));
            stack.push((split,left));
        }
        let (mut native,mut payload) = (Frontier::default(),Frontier::default());
        let mut last = None;
        while at<order.len() && events[order[at]].key==*key {
            let event=&events[order[at]];
            if last!=Some(event.position) {
                assert!(last.is_none_or(|p| p<event.position));
                let mut ordinal = [0u8;9];
                ordinal[1..].copy_from_slice(&event.position.to_be_bytes());
                native.append(hash(&ordinal));
                let mut row = [0u8;41];
                row[0]=2;
                row[1..9].copy_from_slice(&ordinal[1..]);
                row[9..].copy_from_slice(&event.raw_leaf);
                payload.append(hash(&row));
                last=Some(event.position);
            }
            at+=1;
        }
        prior=Some((key,Roots{native:map_leaf(key,native.root()),payload:map_leaf(key,payload.root())}));
    }
    let mut result=prior.unwrap().1;
    while let Some((bit,left))=stack.pop() {
        result=Roots::merge(bit,left,result);
    }
    result
}
