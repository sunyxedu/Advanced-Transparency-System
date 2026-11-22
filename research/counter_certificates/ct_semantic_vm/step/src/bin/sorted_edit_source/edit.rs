use crate::wire::{h, hash, Hash, Input};

pub type Key = (Hash, u64);
pub type Row = (Key, Hash);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Node(pub u64, pub Hash);

impl Node {
    pub fn empty() -> Self {
        Self(0, hash(b""))
    }

    fn leaf((key, raw): Row) -> Self {
        Self(
            1,
            h(&[0], &[b"BHentry1", &key.0, &key.1.to_be_bytes(), &raw]),
        )
    }

    fn join(left: Self, right: Self) -> Self {
        assert!(left.0 != 0 && right.0 != 0);
        Self(
            left.0.checked_add(right.0).unwrap(),
            h(
                b"ASbranch",
                &[
                    &left.0.to_be_bytes(),
                    &left.1,
                    &right.0.to_be_bytes(),
                    &right.1,
                ],
            ),
        )
    }
}

fn fold(stack: &mut Vec<Node>) {
    let right = stack.pop().unwrap();
    let left = stack.pop().unwrap();
    stack.push(Node::join(left, right));
}

fn program(r: &mut Input, leaves: usize, width: usize, mut step: impl FnMut(u8)) {
    if leaves == 0 {
        return;
    }
    let ops = leaves.checked_mul(2).unwrap() - 1;
    let bits = ops.checked_mul(width).unwrap();
    let bytes = r.take(bits.div_ceil(8));
    if bits % 8 != 0 {
        assert_eq!(bytes[bytes.len() - 1] >> (bits % 8), 0);
    }
    for i in 0..ops {
        let offset = i * width;
        step((bytes[offset / 8] >> (offset % 8)) & ((1u8 << width) - 1));
    }
}

pub fn apply(input: &[u8], old_size: u64, old: Node, fresh: &[Row]) -> Node {
    if fresh.is_empty() {
        assert!(input.is_empty());
        return old;
    }
    let mut r = Input(input);
    assert_eq!(r.take(8), b"BEedit01");
    let m = r.u32() as usize;
    assert!(m as u64 <= old.0 && m <= r.0.len() / 41);
    let mut cells = Vec::with_capacity(m);
    for _ in 0..m {
        cells.push(match r.byte() {
            0 => {
                let n = r.u64();
                assert!(n > 0);
                (Node(n, r.hash()), None)
            }
            1 => {
                let k = (r.hash(), r.u64());
                assert!(k.1 < old_size);
                (Node::leaf((k, r.hash())), Some(k))
            }
            _ => panic!("unknown old fragment"),
        });
    }
    let mut stack = Vec::new();
    let mut used = 0;
    program(&mut r, m, 1, |op| {
        if op == 0 {
            stack.push(cells[used].0);
            used += 1;
        } else {
            fold(&mut stack);
        }
    });
    assert_eq!(used, m);
    if m == 0 {
        assert!(old == Node::empty());
    } else {
        assert!(stack.len() == 1 && stack.pop().unwrap() == old);
    }
    used = 0;
    let mut added = 0;
    program(
        &mut r,
        m.checked_add(fresh.len()).unwrap(),
        2,
        |op| match op {
            0 => {
                stack.push(cells[used].0);
                used += 1;
            }
            1 => {
                let row = fresh[added];
                if used != 0 {
                    assert!(cells[used - 1].1.unwrap() < row.0);
                }
                if used < m {
                    assert!(row.0 < cells[used].1.unwrap());
                }
                stack.push(Node::leaf(row));
                added += 1;
            }
            2 => fold(&mut stack),
            _ => panic!("unknown edit operation"),
        },
    );
    r.done();
    assert!(used == m && added == fresh.len() && stack.len() == 1);
    let result = stack.pop().unwrap();
    assert_eq!(result.0, old.0.checked_add(added as u64).unwrap());
    result
}
