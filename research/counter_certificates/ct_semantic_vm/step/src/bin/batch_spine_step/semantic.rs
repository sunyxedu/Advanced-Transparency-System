use crate::origin::Mapped;
use crate::wire::{h, hash, Hash, Input};
use std::collections::{BTreeMap, BTreeSet};

type Name = Option<Vec<u8>>;
#[derive(Clone)]
struct Body {
    name: Name,
    next: Name,
    count: u64,
    root: Hash,
}

fn read_name(r: &mut Input) -> Name {
    let n = r.u32();
    if n == u32::MAX {
        return None;
    }
    assert!((1..=1024).contains(&n));
    let v = r.take(n as usize);
    assert!(v.iter().all(|b| (33..=126).contains(b)));
    Some(v.to_vec())
}
fn write_name(bytes: &mut Vec<u8>, name: &Name) {
    match name {
        None => bytes.extend(u32::MAX.to_be_bytes()),
        Some(v) => {
            bytes.extend((v.len() as u32).to_be_bytes());
            bytes.extend(v);
        }
    }
}
impl Body {
    fn hashed(&self) -> Hash {
        let mut bytes = b"RdPay001".to_vec();
        write_name(&mut bytes, &self.name);
        write_name(&mut bytes, &self.next);
        bytes.extend(self.count.to_be_bytes());
        bytes.extend(self.root);
        hash(&bytes)
    }
}
fn folded(v: &[(u32, Hash)]) -> Hash {
    v.iter()
        .rev()
        .map(|x| x.1)
        .reduce(|r, l| h(&[1], &[&l, &r]))
        .unwrap_or_else(|| hash(&[]))
}
fn extend(state: &mut Body, mut peaks: Vec<(u32, Hash)>, positions: &[u64]) {
    if peaks.is_empty() && state.count.is_power_of_two() {
        peaks.push((state.count.ilog2(), state.root));
    }
    assert_eq!(folded(&peaks), state.root);
    for p in positions {
        let mut v = h(&[0], &[&p.to_be_bytes()]);
        let mut z = 0;
        while peaks.last().is_some_and(|t| t.0 == z) {
            v = h(&[1], &[&peaks.pop().unwrap().1, &v]);
            z += 1;
        }
        assert!(peaks.last().is_none_or(|t| t.0 > z));
        peaks.push((z, v));
    }
    state.count = state.count.checked_add(positions.len() as u64).unwrap();
    state.root = folded(&peaks);
}

pub fn changes(
    r: &mut Input,
    slots: u64,
    names: &[&[u8]],
    rows: &[Mapped],
) -> BTreeMap<u64, (Option<Hash>, Hash)> {
    let mut genuine: BTreeMap<Vec<u8>, Vec<u64>> = BTreeMap::new();
    for row in rows {
        for &k in &row.keys {
            genuine
                .entry(names[k].to_vec())
                .or_default()
                .push(row.position);
        }
    }
    let n = r.u32() as usize;
    assert!(n <= genuine.len());
    let mut known = BTreeMap::new();
    let mut old = BTreeMap::new();
    let mut fresh = BTreeMap::new();
    let mut peaks = BTreeMap::new();
    for _ in 0..n {
        let s = r.u64();
        let name = read_name(r);
        let next = read_name(r);
        assert!(s < slots && (s == 0) == name.is_none() && (next.is_none() || name < next));
        let count = r.u64();
        let root = r.hash();
        assert!(if s == 0 {
            count == 0 && root == hash(&[])
        } else {
            count > 0
        });
        let state = Body {
            name: name.clone(),
            next,
            count,
            root,
        };
        assert!(known.insert(name.clone(), s).is_none() && old.insert(s, state.hashed()).is_none());
        let mut p = Vec::new();
        if name.as_ref().is_some_and(|k| genuine.contains_key(k)) && count.count_ones() > 1 {
            for z in (0..64).rev().filter(|v| count >> v & 1 != 0) {
                p.push((z, r.hash()));
            }
        }
        peaks.insert(s, p);
        fresh.insert(s, state);
    }
    let mut used = BTreeSet::new();
    let mut tails = BTreeMap::new();
    let mut alloc = slots;
    for (k, positions) in genuine {
        let key = Some(k);
        let s = if let Some(&s) = known.get(&key) {
            used.insert(s);
            s
        } else {
            let (_, p) = known
                .range(..&key)
                .next_back()
                .expect("missing actual predecessor");
            let previous = *p;
            used.insert(previous);
            let t = *tails.get(&previous).unwrap_or(&previous);
            let pred = fresh.get_mut(&t).unwrap();
            let right = pred.next.clone();
            assert!(right.is_none() || key < right, "key exceeds the old gap");
            pred.next = key.clone();
            let s = alloc;
            alloc = alloc.checked_add(1).unwrap();
            fresh.insert(
                s,
                Body {
                    name: key,
                    next: right,
                    count: 0,
                    root: hash(&[]),
                },
            );
            tails.insert(previous, s);
            s
        };
        extend(
            fresh.get_mut(&s).unwrap(),
            peaks.remove(&s).unwrap_or_default(),
            &positions,
        );
    }
    assert_eq!(used.len(), old.len());
    fresh
        .into_iter()
        .map(|(s, v)| (s, (old.remove(&s), v.hashed())))
        .collect()
}
