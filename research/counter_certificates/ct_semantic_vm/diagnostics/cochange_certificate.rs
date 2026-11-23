#![no_main]
use risc0_zkvm::{guest::env, sha::{Digest, Impl, Sha256}};
use std::{collections::BTreeMap, io::Read};

type Hash = [u8; 32];
type Ref = [u8; 41];
type Item = (Hash, [u8; 48]);

fn hash(parts: &[&[u8]]) -> Hash {
    let length = parts.iter().map(|p| p.len()).sum();
    let mut data = Vec::with_capacity(length);
    for part in parts { data.extend_from_slice(part); }
    Impl::hash_bytes(&data).as_bytes().try_into().unwrap()
}

struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (first, rest) = self.0.split_at(n); self.0 = rest; first
    }
    fn u32(&mut self) -> usize { u32::from_be_bytes(self.take(4).try_into().unwrap()) as usize }
    fn hash(&mut self) -> Hash { self.take(32).try_into().unwrap() }
}
fn u64_at(v: &[u8]) -> u64 { u64::from_be_bytes(v[..8].try_into().unwrap()) }
fn bit(k: &Hash, d: usize) -> bool { k[d / 8] & (128 >> (d % 8)) != 0 }
fn native(items: &[Item]) -> Hash {
    match items.len() {
        0 => hash(&[b"BMEMPTY1"]),
        1 => hash(&[b"BMLEAF01", &items[0].0, &items[0].1]),
        n => {
            let a = &items[0].0; let z = &items[n - 1].0;
            let d = (0..256).find(|&d| bit(a,d) != bit(z,d)).unwrap();
            let m = items.partition_point(|v| !bit(&v.0,d));
            assert!(m > 0 && m < n);
            hash(&[b"BMFORK01", &[d as u8], &native(&items[..m]), &native(&items[m..])])
        }
    }
}
fn rfc(items: &[Hash]) -> Hash {
    match items.len() {
        0 => hash(&[b""]),
        1 => items[0],
        n => {
            let left = n.next_power_of_two() / 2;
            hash(&[&[1], &rfc(&items[..left]), &rfc(&items[left..])])
        }
    }
}
fn balanced(r: &mut Input, entries: &[(Hash, Vec<u8>)], depth: usize, empty: &Ref) -> Ref {
    if entries.is_empty() { return *empty; }
    assert!(depth < 64);
    let i = r.u32();
    assert!(i < entries.len());
    let l = balanced(r,&entries[..i],depth+1,empty);
    let z = balanced(r,&entries[i+1..],depth+1,empty);
    assert!(l[8].abs_diff(z[8]) <= 1);
    let (k,v) = &entries[i];
    let mut out = [0u8;41];
    out[..8].copy_from_slice(&(entries.len() as u64).to_be_bytes());
    out[8] = 1 + l[8].max(z[8]);
    out[9..].copy_from_slice(&hash(&[b"CCavl001",&l,k,&(v.len() as u32).to_be_bytes(),v,&z]));
    out
}
fn number_key(v: usize) -> Hash {
    let mut out = [0u8;32]; out[24..].copy_from_slice(&(v as u64).to_be_bytes()); out
}

fn refine(previous: &BTreeMap<Hash,[u8;48]>, items: &[Item], owners: &mut BTreeMap<Hash,usize>, count: &mut usize) {
    let old_count = *count;
    let mut members = vec![Vec::new(); old_count];
    let mut changed = vec![Vec::new(); old_count];
    let mut born = Vec::new();
    for (k, v) in items {
        match owners.get(k).copied() {
            None => { assert!(!previous.contains_key(k)); born.push(*k); },
            Some(g) => {
                members[g].push(*k);
                if previous.get(k).unwrap() != v { changed[g].push(*k); }
            }
        }
    }
    assert_eq!(members.iter().map(Vec::len).sum::<usize>(), owners.len());
    for g in 0..old_count {
        if changed[g].is_empty() || changed[g].len() == members[g].len() { continue; }
        let move_changed = 2 * changed[g].len() <= members[g].len();
        for key in &members[g] {
            if changed[g].binary_search(key).is_ok() == move_changed { owners.insert(*key,*count); }
        }
        *count += 1;
    }
    if !born.is_empty() {
        for key in born { owners.insert(key,*count); }
        *count += 1;
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new(); env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"CCroot01");
    let authority = r.hash(); let policy = r.hash(); let native_journal = r.take(362);
    assert_eq!(&native_journal[..9], b"BIclaim1\x02");
    assert_eq!(u64_at(&native_journal[74..]), 0);
    env::verify(Digest::from(authority), native_journal).unwrap();
    let scope = &native_journal[10..42];
    let epochs = u64_at(&native_journal[218..]);
    let target = r.u32();
    assert!(target > 0 && target as u64 <= epochs && epochs <= 1 << 20);
    let mut roots = Vec::new(); let mut history = Vec::new();
    let mut owners = BTreeMap::new(); let mut old = BTreeMap::new(); let mut groups = 0usize;
    let mut empty = [0u8;41]; empty[9..].copy_from_slice(&hash(&[b"CCempty1"]));
    let mut old_size = 0u64;
    for epoch in 1..=epochs {
        if epoch > target as u64 { history.push(r.hash()); continue; }
        let state = r.take(72); let vm = r.hash();
        let size = u64_at(state); assert!(old_size < size); old_size = size;
        history.push(hash(&[&[0], b"BIissue1",scope,&epoch.to_be_bytes(),state,&vm]));
        let n = r.u32(); assert!(n <= 1 << 20);
        let mut items: Vec<Item> = Vec::with_capacity(n);
        for _ in 0..n {
            let k = r.hash(); let h: [u8;48] = r.take(48).try_into().unwrap();
            assert!(items.last().is_none_or(|(p,_)| *p < k));
            assert!(u64_at(&h) <= size && u64_at(&h[8..]) > 0 && u64_at(&h[8..]) <= u64_at(&h));
            items.push((k,h));
        }
        assert_eq!(native(&items),state[40..72]);
        refine(&old,&items,&mut owners,&mut groups);
        assert_eq!(owners.len(),items.len());
        let mapped: Vec<_> = owners.iter().map(|(k,g)|(*k,(*g as u64).to_be_bytes().to_vec())).collect();
        let own = balanced(&mut r,&mapped,0,&empty);
        let mut leaves = vec![Vec::new();groups];
        for (k,h) in &items { leaves[owners[k]].push((*k,h[16..].to_vec())); }
        let mut index = Vec::with_capacity(groups);
        for (g, group) in leaves.iter().enumerate() {
            assert!(!group.is_empty());
            index.push((number_key(g),balanced(&mut r,group,0,&empty).to_vec()));
        }
        let dir = balanced(&mut r,&index,0,&empty);
        let value = hash(&[b"CCstate1",&policy,scope,&epoch.to_be_bytes(),&state[..40],&vm,&own,&dir]);
        roots.push(hash(&[&[0],b"CChist01",&epoch.to_be_bytes(),&value]));
        old = items.into_iter().collect();
    }
    assert!(r.0.is_empty());
    assert_eq!(rfc(&history),native_journal[330..362]);
    env::commit_slice(b"CCseal01"); env::commit_slice(&authority); env::commit_slice(&hash(&[native_journal]));
    env::commit_slice(&policy); env::commit_slice(scope); env::commit_slice(&(target as u64).to_be_bytes());
    env::commit_slice(&rfc(&roots));
}
