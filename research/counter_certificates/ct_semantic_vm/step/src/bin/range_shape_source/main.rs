//! Authenticate an arbitrary rebracketing and its exact worst point and contiguous-range costs.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct Part {
    size: u64,
    digest: Hash,
    height: u32,
    left: u32,
    right: u32,
    hidden: u32,
}
impl Part {
    fn atom(value: Hash) -> Self {
        Self {
            size: 1,
            digest: value,
            height: 0,
            left: 0,
            right: 0,
            hidden: 0,
        }
    }
    fn join(a: Self, b: Self) -> Self {
        Self {
            size: a.size.checked_add(b.size).unwrap(),
            digest: h(
                b"ASbranch",
                &[
                    &a.size.to_be_bytes(),
                    &a.digest,
                    &b.size.to_be_bytes(),
                    &b.digest,
                ],
            ),
            height: 1 + a.height.max(b.height),
            left: (1 + a.left).max(b.left),
            right: a.right.max(1 + b.right),
            hidden: (1 + a.hidden.max(b.hidden)).max(a.right + b.left),
        }
    }
}
fn root(tape: &[u8], rows: &[Hash], ops: usize) -> Part {
    if ops % 8 != 0 {
        assert_eq!(tape[tape.len() - 1] & ((1u8 << (8 - ops % 8)) - 1), 0);
    }
    if rows.is_empty() {
        let mut value = Part::atom(hash(b""));
        value.size = 0;
        return value;
    }
    let mut stack = Vec::new();
    let mut i = 0;
    for pos in 0..ops {
        if (tape[pos / 8] >> (7 - pos % 8)) & 1 == 0 {
            stack.push(Part::atom(rows[i]));
            i += 1;
        } else {
            let b = stack.pop().unwrap();
            let a = stack.pop().unwrap();
            stack.push(Part::join(a, b));
        }
    }
    assert!(stack.len() == 1 && i == rows.len());
    stack.pop().unwrap()
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = Input(&input);
    assert_eq!(r.take(8), b"QSinpt01");
    let image = r.hash();
    let certified = r.field();
    env::verify(Digest::from(image), certified).unwrap();
    let mut old = Input(certified);
    assert_eq!(old.take(8), b"BHclaim1");
    old.hash();
    let epoch = old.u32();
    let size = old.u64();
    assert!(epoch > 0 && u64::from(epoch) <= size);
    old.hash();
    old.hash();
    let n = old.u64();
    let source = old.hash();
    old.hash();
    let roles = old.byte();
    assert!((1..=2).contains(&roles));
    old.take(usize::from(roles) * 64);
    old.done();
    let count = usize::try_from(n).unwrap();
    let ops = count.checked_mul(2).unwrap().saturating_sub(1);
    let before = r.take(ops.div_ceil(8));
    let after = r.take(ops.div_ceil(8));
    assert_eq!(r.0.len(), count.checked_mul(32).unwrap());
    let rows: Vec<Hash> = (0..n).map(|_| r.hash()).collect();
    r.done();
    let checked = root(before, &rows, ops);
    assert_eq!((checked.size, checked.digest), (n, source));
    let target = root(after, &rows, ops);
    let mut claim = b"QSshape1".to_vec();
    claim.extend(image);
    claim.extend(hash(certified));
    claim.extend(n.to_be_bytes());
    claim.extend(target.digest);
    for v in [target.height, target.left, target.right, target.hidden] {
        claim.extend(v.to_be_bytes());
    }
    env::commit_slice(&claim);
}
