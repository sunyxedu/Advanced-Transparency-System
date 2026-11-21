use super::wire::{h, Hash, Input};

fn empty(scope: &Hash) -> Hash {
    h(b"AFempty1", &[scope])
}
fn node(scope: &Hash, level: u8, l: &Hash, r: &Hash) -> Hash {
    h(b"AFnode01", &[scope, &[level], l, r])
}
fn link(scope: &Hash, level: u8, block: &Hash, tail: &Hash) -> Hash {
    h(b"AFlink01", &[scope, &[level], block, tail])
}
fn root(scope: &Hash, count: u64, top: &Hash) -> Hash {
    h(b"AFroot01", &[scope, &count.to_be_bytes(), top])
}

pub fn singleton(scope: &Hash, value: &Hash) -> Hash {
    root(scope, 1, &link(scope, 0, value, &empty(scope)))
}

#[allow(dead_code)]
pub fn empty_root(scope: &Hash) -> Hash {
    root(scope, 0, &empty(scope))
}

fn carry_prefix(mut n: u64, mut incoming: u64) -> usize {
    let mut count = 0;
    while incoming != 0 && n != 0 {
        let digit = if n & 1 == 1 { 1 } else { 2 };
        incoming = (incoming + digit - 1) / 2;
        count += digit;
        n = (n - digit) / 2;
    }
    count as usize
}

type Change = (u64, Hash, Hash);

fn subtree(
    scope: &Hash,
    start: u64,
    height: u8,
    changes: &mut &[Change],
    r: &mut Input<'_>,
) -> (Hash, Hash) {
    if changes.first().is_none_or(|c| c.0 < start) {
        let d = r.hash();
        return (d, d);
    }
    if height == 0 {
        let (i, old, new) = changes[0];
        assert_eq!(i, start);
        *changes = &changes[1..];
        return (old, new);
    }
    let (r0, r1) = subtree(
        scope,
        start + (1u64 << (height - 1)),
        height - 1,
        changes,
        r,
    );
    let (l0, l1) = subtree(scope, start, height - 1, changes, r);
    (node(scope, height, &l0, &r0), node(scope, height, &l1, &r1))
}

pub fn apply(
    scope: &Hash,
    previous: Hash,
    count: u64,
    updates: &[Change],
    added: &[Hash],
    bytes: &[u8],
) -> Hash {
    if updates.is_empty() && added.is_empty() {
        assert!(bytes.is_empty());
        return previous;
    }
    assert!(
        updates.iter().all(|x| x.0 < count && x.1 != x.2)
            && updates.windows(2).all(|x| x[0].0 > x[1].0)
    );
    let result_count = count.checked_add(added.len() as u64).unwrap();
    let mut r = Input(bytes);
    let minimum = carry_prefix(count, added.len() as u64);
    let mut updates = updates;
    let mut prior = Vec::new();
    let mut blocks = Vec::new();
    let (mut n, mut stop, mut height) = (count, count, 0);
    'ranks: while n != 0 {
        let digit = if n & 1 == 1 { 1 } else { 2 };
        for _ in 0..digit {
            if prior.len() >= minimum && updates.is_empty() {
                break 'ranks;
            }
            stop -= 1u64 << height;
            let (old, new) = subtree(scope, stop, height, &mut updates, &mut r);
            prior.push((height, old));
            blocks.push((height, new));
        }
        n = (n - digit) / 2;
        height += 1;
    }
    assert!(updates.is_empty());
    let tail = if stop == 0 { empty(scope) } else { r.hash() };
    r.done();
    let mut original = tail;
    for (height, block) in prior.into_iter().rev() {
        original = link(scope, height, &block, &original);
    }
    assert_eq!(root(scope, count, &original), previous);
    // The newest block is at the end of this working vector. A carry never needs the undisclosed suffix.
    blocks.reverse();
    let mut kept = Vec::new();
    for value in added {
        let (mut h, mut item) = (0, *value);
        while blocks.len() >= 2
            && blocks[blocks.len() - 1].0 == h
            && blocks[blocks.len() - 2].0 == h
        {
            let (_, recent) = blocks.pop().unwrap();
            let (_, older) = blocks.pop().unwrap();
            kept.push((h, item));
            h += 1;
            item = node(scope, h, &older, &recent);
        }
        blocks.push((h, item));
        blocks.extend(kept.drain(..).rev());
    }
    let mut end = tail;
    for (height, block) in blocks {
        end = link(scope, height, &block, &end);
    }
    root(scope, result_count, &end)
}
