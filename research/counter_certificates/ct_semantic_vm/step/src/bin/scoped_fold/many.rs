use crate::contract::{change, Desc, Suite};
use crate::wire::Input;

#[derive(Default)]
struct Builder {
    nodes: Vec<Desc>,
    operators: Vec<u8>,
    previous: Option<Desc>,
}

impl Builder {
    fn reduce(&mut self, suite: &Suite) {
        self.operators.pop().unwrap();
        let b = self.nodes.pop().unwrap();
        let a = self.nodes.last_mut().unwrap();
        *a = suite.join(*a, b);
    }

    fn push(&mut self, suite: &Suite, d: Desc) {
        assert!(d.count > 0);
        if let Some(p) = self.previous {
            assert!(p.end() <= d.base);
            let height = (64 - (p.base ^ d.base).leading_zeros()) as u8;
            while self.operators.last().is_some_and(|&h| h < height) {
                self.reduce(suite);
            }
            self.operators.push(height);
        }
        self.nodes.push(d);
        self.previous = Some(d);
    }

    fn finish(mut self, suite: &Suite) -> Desc {
        while !self.operators.is_empty() {
            self.reduce(suite);
        }
        self.nodes.pop().unwrap_or(suite.empty)
    }
}

fn participants(r: &mut Input, size: usize, degree: usize) -> Vec<usize> {
    assert!(degree > 0 && degree <= size);
    let count = degree.min(size - degree);
    let mut selected = Vec::with_capacity(count);
    if count != 0 {
        let width = (size / count).ilog2() as usize;
        let upper = ((size - 1) >> width) + count;
        let low = r.take((width * count).div_ceil(8));
        let high = r.take(upper.div_ceil(8));
        let (mut pos, mut carry, mut fill) = (0usize, 0u64, 0usize);
        for (i, &bits) in high.iter().enumerate() {
            let mut ones = bits;
            while ones != 0 {
                let at = 8 * i + ones.trailing_zeros() as usize;
                assert!(at < upper && selected.len() < count);
                while fill < width {
                    carry |= u64::from(low[pos]) << fill;
                    pos += 1;
                    fill += 8;
                }
                let id =
                    ((at - selected.len()) << width) + (carry & ((1u64 << width) - 1)) as usize;
                assert!(id < size && selected.last().is_none_or(|&prev| prev < id));
                selected.push(id);
                carry >>= width;
                fill -= width;
                ones &= ones - 1;
            }
        }
        assert!(selected.len() == count && pos == low.len() && carry == 0);
    }
    if count == degree {
        return selected;
    }
    let mut missing = selected.into_iter().peekable();
    (0..size)
        .filter(|&i| {
            if missing.peek() == Some(&i) {
                missing.next();
                false
            } else {
                true
            }
        })
        .collect()
}

pub(super) fn compose(s: &Suite, roots: &[Desc], r: &mut Input) -> Desc {
    assert_eq!(r.take(8), b"SCmany01");
    let mut builders: Vec<_> = (0..roots.len()).map(|_| Builder::default()).collect();
    let mut union = Builder::default();
    loop {
        match r.byte() {
            0 => break,
            1 => (),
            _ => panic!("invalid spatial group"),
        }
        let (base, height, count) = (r.u64(), r.byte(), r.u64());
        let degree = r.u32() as usize;
        let (mut first, mut previous) = (None, None);
        for i in participants(r, roots.len(), degree) {
            let root = roots[i];
            assert!(count > 0 && count <= root.count);
            let (before, after) = if (base, height, count) == (root.base, root.height, root.count) {
                assert!(previous.is_none_or(|p| p == root.before));
                (root.before, root.after)
            } else {
                let before = previous.unwrap_or_else(|| r.hash());
                let flag = r.byte();
                (before, change(r, flag, before))
            };
            let d = Desc {
                base,
                height,
                count,
                before,
                after,
            };
            s.validate(d);
            builders[i].push(s, d);
            first.get_or_insert(before);
            previous = Some(after);
        }
        union.push(
            s,
            Desc {
                base,
                height,
                count,
                before: first.unwrap(),
                after: previous.unwrap(),
            },
        );
    }
    for (builder, root) in builders.into_iter().zip(roots) {
        assert_eq!(builder.finish(s), *root);
    }
    union.finish(s)
}
