#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
mod index {
    use risc0_zkvm::sha::{Impl, Sha256};
    pub type Hash = [u8; 32];
    pub fn hash(data: &[u8]) -> Hash {
        Impl::hash_bytes(data).as_bytes().try_into().unwrap()
    }
}
mod avl;
#[allow(dead_code)]
mod core;
#[allow(dead_code)]
mod history;
use avl::{Edit, Ref, Session};
use index::{hash, Hash};

pub fn read<const N: usize>(r: &mut impl Read) -> [u8; N] {
    let mut b = [0; N];
    r.read_exact(&mut b).unwrap();
    b
}
pub fn number(r: &mut impl Read) -> usize {
    u32::from_be_bytes(read(r)) as usize
}
fn word(r: &mut impl Read) -> u64 {
    u64::from_be_bytes(read(r))
}
fn cat(parts: &[&[u8]]) -> Hash {
    let mut v = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
    for p in parts {
        v.extend_from_slice(p);
    }
    hash(&v)
}
fn node(l: Hash, r: Hash) -> Hash {
    cat(&[&[1], &l, &r])
}
fn proof(r: &mut impl Read, n: u64, i: u64, h: Hash) -> Hash {
    assert!(i < n);
    if n == 1 {
        return h;
    }
    let left = 1u64 << (63 - (n - 1).leading_zeros());
    if i < left {
        let v = proof(r, left, i, h);
        node(v, read(r))
    } else {
        let v = proof(r, n - left, i - left, h);
        node(read(r), v)
    }
}
fn push(peaks: &mut Vec<(u64, Hash)>, mut width: u64, mut root: Hash) {
    while peaks.last().is_some_and(|(w, _)| *w == width) {
        root = node(peaks.pop().unwrap().1, root);
        width *= 2;
    }
    assert!(peaks.last().is_none_or(|(w, _)| *w > width));
    peaks.push((width, root));
}
fn fold(xs: &[(u64, Hash)]) -> Hash {
    xs.iter()
        .rev()
        .map(|v| v.1)
        .reduce(|r, l| node(l, r))
        .unwrap_or_else(|| hash(b""))
}
fn code(g: u64) -> Hash {
    let mut a = [0u8; 32];
    a[24..].copy_from_slice(&g.to_be_bytes());
    a
}
fn posting(v: history::Item) -> Vec<u8> {
    let mut b = b"NPBHEAD1".to_vec();
    v.encode(&mut b);
    hash(&b).to_vec()
}
fn state(
    tag: &[u8],
    policy: &Hash,
    scope: &Hash,
    epoch: u64,
    size: u64,
    raw: Hash,
    chain: Hash,
    registry: Ref,
    groups: Ref,
) -> Hash {
    cat(&[
        tag,
        policy,
        scope,
        &epoch.to_be_bytes(),
        &size.to_be_bytes(),
        &raw,
        &chain,
        &registry,
        &groups,
    ])
}
fn update_groups(
    c: &mut Session,
    registry: Ref,
    groups: Ref,
    mut born: Vec<(Hash, Vec<u8>)>,
    changed: BTreeMap<u64, Vec<(Hash, Vec<u8>, Vec<u8>)>>,
) -> (Ref, Ref) {
    let old_groups = avl::size(&groups);
    let mut fresh = old_groups;
    let mut edits: Vec<Edit> = Vec::new();
    for (g, mut delta) in changed {
        assert!(g < old_groups);
        let before = c.find(groups, &code(g)).unwrap();
        let prior: Ref = before.as_slice().try_into().unwrap();
        let d = delta.len() as u64;
        let total = avl::size(&prior);
        assert!(d > 0 && d <= total);
        delta.sort_by_key(|v| v.0);
        let (left, moved) = if d < total && 2 * d <= total {
            let patch: Vec<_> = delta
                .iter()
                .map(|(k, v, _)| (*k, Some(v.clone()), None))
                .collect();
            (
                c.update(prior, &patch),
                delta
                    .iter()
                    .map(|(k, _, v)| (*k, v.clone()))
                    .collect::<Vec<_>>(),
            )
        } else {
            let mut expected: BTreeMap<_, _> = delta.iter().map(|(k, v, _)| (*k, v)).collect();
            let mut old = Vec::new();
            c.entries(prior, &mut old);
            let mut remain = Vec::new();
            for (k, v) in old {
                if let Some(c) = expected.remove(&k) {
                    assert_eq!(*c, v);
                } else {
                    remain.push((k, v));
                }
            }
            assert!(expected.is_empty());
            let new: Vec<_> = delta.iter().map(|(k, _, v)| (*k, v.clone())).collect();
            (c.build(&new), remain)
        };
        edits.push((code(g), Some(before), Some(left.to_vec())));
        if !moved.is_empty() {
            edits.push((code(fresh), None, Some(c.build(&moved).to_vec())));
            fresh = fresh.checked_add(1).unwrap();
        }
    }
    born.sort_by_key(|v| v.0);
    if !born.is_empty() {
        edits.push((code(fresh), None, Some(c.build(&born).to_vec())));
        fresh = fresh.checked_add(1).unwrap();
    }
    edits.sort_by_key(|v| v.0);
    let updated = if fresh == old_groups {
        c.replace(groups, &edits)
    } else {
        c.update(groups, &edits)
    };
    assert_eq!(avl::size(&updated), fresh);
    let registrations: Vec<_> = born
        .iter()
        .map(|(k, _)| (*k, None, Some(vec![0u8; 8])))
        .collect();
    (c.update(registry, &registrations), updated)
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut r = std::io::BufReader::with_capacity(8192, env::stdin());
    assert_eq!(&read::<8>(&mut r), b"CLnext01");
    let image: Hash = read(&mut r);
    let parent = read::<176>(&mut r);
    let bi = read::<362>(&mut r);
    assert_eq!(&parent[..8], b"CCseal01");
    assert_eq!(&bi[..9], b"BIclaim1\x02");
    assert_eq!(parent[40..72], hash(&bi));
    assert_eq!(parent[104..136], bi[10..42]);
    env::verify(Digest::from(image), &parent).unwrap();
    let policy: Hash = parent[72..104].try_into().unwrap();
    let scope: Hash = parent[104..136].try_into().unwrap();
    let start_epoch = u64::from_be_bytes(parent[136..144].try_into().unwrap());
    assert!(start_epoch > 0);
    let native_end = u64::from_be_bytes(bi[218..226].try_into().unwrap());
    assert!(native_end <= 1 << 20);
    let mut size = word(&mut r);
    let mut raw: Hash = read(&mut r);
    let mut chain: Hash = read(&mut r);
    let mut registry: Ref = read(&mut r);
    let mut groups: Ref = read(&mut r);
    let old = state(
        b"CCstate1",
        &policy,
        &scope,
        start_epoch,
        size,
        raw,
        chain,
        registry,
        groups,
    );
    let leaf = cat(&[&[0], b"CChist01", &start_epoch.to_be_bytes(), &old]);
    assert_eq!(
        proof(&mut r, start_epoch, start_epoch - 1, leaf),
        parent[144..176]
    );
    let mut peaks = Vec::new();
    for b in (0..64).rev() {
        let w = 1u64 << b;
        if size & w != 0 {
            peaks.push((w, read(&mut r)));
        }
    }
    assert_eq!(fold(&peaks), raw);
    let steps = number(&mut r) as u64;
    assert!(steps > 0 && start_epoch.checked_add(steps).unwrap() <= native_end);
    let mut published = Vec::new();
    for t in 1..=steps {
        let count = number(&mut r) as u64;
        let keys = number(&mut r);
        assert!(count > 0 && count <= 1 << 20 && keys <= 1 << 20);
        let end = size.checked_add(count).unwrap();
        let widths = core::widths(size, count);
        let tiles: Vec<Hash> = widths.iter().map(|_| read(&mut r)).collect();
        let mut seen = BTreeSet::new();
        let mut rows = Vec::new();
        let mut born = Vec::new();
        let mut changed = BTreeMap::new();
        for _ in 0..keys {
            let key: Hash = read(&mut r);
            assert!(seen.insert(key));
            let piece = history::read_compact(&mut r);
            assert!(size <= piece.first && piece.last < end);
            let g = word(&mut r);
            let (old, new) = history::compact_update(&mut r, None, piece);
            let next = posting(new);
            if let Some(v) = old {
                assert!(g != u64::MAX);
                changed
                    .entry(g)
                    .or_insert_with(Vec::new)
                    .push((key, posting(v), next));
            } else {
                assert_eq!(g, u64::MAX);
                born.push((key, next));
            }
            rows.push((key, piece));
        }
        chain = cat(&[
            b"CPCHAIN1",
            &chain,
            &core::statement(policy, size, count, &tiles, &rows),
        ]);
        for (w, h) in widths.into_iter().zip(tiles) {
            push(&mut peaks, w, h);
        }
        size = end;
        raw = fold(&peaks);
        let mut session = Session::load(&mut r);
        (registry, groups) = update_groups(&mut session, registry, groups, born, changed);
        let epoch = start_epoch + t;
        let next = state(
            b"CCless01",
            &policy,
            &scope,
            epoch,
            size,
            raw,
            chain,
            registry,
            groups,
        );
        push(
            &mut published,
            1,
            cat(&[&[0], b"CLhist01", &epoch.to_be_bytes(), &next]),
        );
    }
    let epoch = start_epoch + steps;
    let original_mapping: Hash = read(&mut r);
    let next = cat(&[
        &[0],
        b"BIissue1",
        &scope,
        &epoch.to_be_bytes(),
        &size.to_be_bytes(),
        &raw,
        &original_mapping,
        &chain,
    ]);
    assert_eq!(proof(&mut r, native_end, epoch - 1, next), bi[330..362]);
    assert_eq!(r.read(&mut [0; 1]).unwrap(), 0);
    env::commit_slice(b"CLseal01");
    env::commit_slice(&image);
    env::commit_slice(&parent);
    env::commit_slice(&epoch.to_be_bytes());
    env::commit_slice(&fold(&published));
}
