use crate::{
    index::{hash, Hash},
    number, read,
};
use std::{collections::BTreeMap, io::Read};

pub type Ref = [u8; 41];
type Body = (Ref, Hash, Vec<u8>, Ref);
pub type Edit = (Hash, Option<Vec<u8>>, Option<Vec<u8>>);
pub fn size(r: &Ref) -> u64 {
    u64::from_be_bytes(r[..8].try_into().unwrap())
}
pub fn empty() -> Ref {
    let mut out = [0u8; 41];
    out[9..].copy_from_slice(&hash(b"CCempty1"));
    out
}
fn reference(l: Ref, k: Hash, v: &[u8], r: Ref) -> Ref {
    assert!(!v.is_empty() && l[8].abs_diff(r[8]) <= 1);
    let mut bytes = Vec::with_capacity(126 + v.len());
    bytes.extend_from_slice(b"CCavl001");
    bytes.extend_from_slice(&l);
    bytes.extend_from_slice(&k);
    bytes.extend_from_slice(&(v.len() as u32).to_be_bytes());
    bytes.extend_from_slice(v);
    bytes.extend_from_slice(&r);
    let mut out = [0; 41];
    out[..8].copy_from_slice(
        &size(&l)
            .checked_add(size(&r))
            .unwrap()
            .checked_add(1)
            .unwrap()
            .to_be_bytes(),
    );
    out[8] = l[8].max(r[8]).checked_add(1).unwrap();
    out[9..].copy_from_slice(&hash(&bytes));
    out
}

pub struct Session {
    known: BTreeMap<Ref, Body>,
    nil: Ref,
}
impl Session {
    pub fn load(r: &mut impl Read) -> Self {
        let n = number(r);
        assert!(n <= 1 << 20);
        let mut result = Self {
            known: BTreeMap::new(),
            nil: empty(),
        };
        for _ in 0..n {
            let left = read(r);
            let key = read(r);
            let length = number(r);
            assert!(length == 8 || length == 32 || length == 41);
            let mut v = vec![0; length];
            r.read_exact(&mut v).unwrap();
            let right = read(r);
            for child in [&left, &right] {
                assert!(
                    *child == result.nil || (child[8] > 0 && u64::from(child[8]) <= size(child))
                );
            }
            let tag = reference(left, key, &v, right);
            assert!(result.known.insert(tag, (left, key, v, right)).is_none());
        }
        result
    }
    fn open(&self, r: Ref) -> Body {
        self.known.get(&r).unwrap().clone()
    }
    fn make(&mut self, l: Ref, k: Hash, v: Vec<u8>, r: Ref) -> Ref {
        let id = reference(l, k, &v, r);
        self.known.insert(id, (l, k, v, r));
        id
    }
    fn balance(&mut self, l: Ref, k: Hash, v: Vec<u8>, r: Ref) -> Ref {
        if i32::from(l[8]) > i32::from(r[8]) + 1 {
            let (ll, lk, lv, lr) = self.open(l);
            if ll[8] >= lr[8] {
                let right = self.make(lr, k, v, r);
                return self.make(ll, lk, lv, right);
            }
            let (a, p, q, b) = self.open(lr);
            let left = self.make(ll, lk, lv, a);
            let right = self.make(b, k, v, r);
            return self.make(left, p, q, right);
        }
        if i32::from(r[8]) > i32::from(l[8]) + 1 {
            let (rl, rk, rv, rr) = self.open(r);
            if rr[8] >= rl[8] {
                let left = self.make(l, k, v, rl);
                return self.make(left, rk, rv, rr);
            }
            let (a, p, q, b) = self.open(rl);
            let left = self.make(l, k, v, a);
            let right = self.make(b, rk, rv, rr);
            return self.make(left, p, q, right);
        }
        self.make(l, k, v, r)
    }
    fn join(&mut self, l: Ref, k: Hash, v: Vec<u8>, r: Ref) -> Ref {
        if i32::from(l[8]) > i32::from(r[8]) + 1 {
            let (a, p, q, b) = self.open(l);
            let right = self.join(b, k, v, r);
            return self.balance(a, p, q, right);
        }
        if i32::from(r[8]) > i32::from(l[8]) + 1 {
            let (a, p, q, b) = self.open(r);
            let left = self.join(l, k, v, a);
            return self.balance(left, p, q, b);
        }
        self.make(l, k, v, r)
    }
    fn split(&mut self, r: Ref, key: &Hash) -> (Ref, Option<Vec<u8>>, Ref) {
        if r == self.nil {
            return (r, None, r);
        }
        let (a, k, v, b) = self.open(r);
        match k.cmp(key) {
            std::cmp::Ordering::Equal => (a, Some(v), b),
            std::cmp::Ordering::Less => {
                let (x, old, y) = self.split(b, key);
                (self.join(a, k, v, x), old, y)
            }
            std::cmp::Ordering::Greater => {
                let (x, old, y) = self.split(a, key);
                (x, old, self.join(y, k, v, b))
            }
        }
    }
    pub fn build(&mut self, values: &[(Hash, Vec<u8>)]) -> Ref {
        if values.is_empty() {
            return self.nil;
        }
        let m = values.len() / 2;
        let left = self.build(&values[..m]);
        let right = self.build(&values[m + 1..]);
        self.make(left, values[m].0, values[m].1.clone(), right)
    }
    fn pop_min(&mut self, r: Ref) -> (Hash, Vec<u8>, Ref) {
        let (a, k, v, b) = self.open(r);
        if a == self.nil {
            return (k, v, b);
        }
        let (x, y, remain) = self.pop_min(a);
        (x, y, self.balance(remain, k, v, b))
    }
    fn concat(&mut self, l: Ref, r: Ref) -> Ref {
        if l == self.nil {
            return r;
        }
        if r == self.nil {
            return l;
        }
        let (k, v, rest) = self.pop_min(r);
        self.join(l, k, v, rest)
    }
    pub fn update(&mut self, r: Ref, edits: &[Edit]) -> Ref {
        if edits.is_empty() {
            return r;
        }
        let m = edits.len() / 2;
        let (k, old, new) = &edits[m];
        let (a, before, b) = self.split(r, k);
        assert_eq!(&before, old);
        let l = self.update(a, &edits[..m]);
        let z = self.update(b, &edits[m + 1..]);
        if let Some(v) = new {
            self.join(l, *k, v.clone(), z)
        } else {
            assert!(old.is_some());
            self.concat(l, z)
        }
    }
    pub fn replace(&mut self, r: Ref, edits: &[Edit]) -> Ref {
        if edits.is_empty() {
            return r;
        }
        let (l, k, mut v, z) = self.open(r);
        let mid = edits.partition_point(|a| a.0 < k);
        let hit = mid < edits.len() && edits[mid].0 == k;
        if hit {
            assert_eq!(edits[mid].1.as_ref(), Some(&v));
            v = edits[mid].2.clone().unwrap();
        }
        let left = self.replace(l, &edits[..mid]);
        let right = self.replace(z, &edits[mid + usize::from(hit)..]);
        self.make(left, k, v, right)
    }
    pub fn find(&self, mut r: Ref, key: &Hash) -> Option<Vec<u8>> {
        while r != self.nil {
            let (l, k, v, z) = self.open(r);
            if k == *key {
                return Some(v);
            }
            r = if *key < k { l } else { z };
        }
        None
    }
    pub fn entries(&self, r: Ref, out: &mut Vec<(Hash, Vec<u8>)>) {
        if r != self.nil {
            let (l, k, v, z) = self.open(r);
            self.entries(l, out);
            out.push((k, v));
            self.entries(z, out);
        }
    }
}
