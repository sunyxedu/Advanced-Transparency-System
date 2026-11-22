//! Certify the Elias-omega historical root by applying the same sparse rewrite to two chronological layouts.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../../age_geometry.rs"]
mod age;
#[path = "../covering_history/capacities.rs"]
mod limits;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, Hash, Input};
type Cell = (u64, Hash);

fn join(a: Cell, b: Cell) -> Cell {
    (
        a.0.checked_add(b.0).unwrap(),
        h(
            b"ASbranch",
            &[&a.0.to_be_bytes(), &a.1, &b.0.to_be_bytes(), &b.1],
        ),
    )
}

fn omega_capacity() -> Vec<u32> {
    // Shifting every length by one leaves the compressed native tree unchanged.
    let mut capacities = Vec::new();
    let mut previous = 0;
    for t in 0..32 {
        let mut k = 1u64 << t;
        let mut budget = 0;
        while k > 1 {
            let next = k.ilog2();
            budget += next + 1;
            k = u64::from(next);
        }
        capacities.resize(budget as usize, previous);
        previous = ((1u64 << (t + 1)) - 1) as u32;
        capacities.push(previous);
    }
    capacities
}

struct Source {
    policy: Hash,
    era: u32,
    size: u64,
    count: u64,
    normal: Hash,
}

fn original(journal: &[u8], bh: Hash) -> Source {
    let mut r = Input(journal);
    assert_eq!(r.take(8), b"AVclm001");
    let origin = r.byte();
    assert!(origin <= 1 && r.byte() == 0 && r.hash() == if origin == 0 { bh } else { [0; 32] });
    let policy = r.hash();
    let era = r.u32();
    let size = r.u64();
    r.take(64);
    let p = r.u32();
    let d = r.u32();
    let count = r.u64();
    let normal = r.hash();
    assert!(
        era > 0 && u64::from(era) <= size && d <= p && count == 1 + u64::from(p) + 2 * u64::from(d)
    );
    let kinds = r.byte();
    assert!((1..=2).contains(&kinds));
    r.take(usize::from(kinds) * 64);
    r.done();
    Source {
        policy,
        era,
        size,
        count,
        normal,
    }
}

struct Edit {
    at: u64,
    before: Hash,
    after: Hash,
}

struct View<'a> {
    g: age::Geometry,
    old: u64,
    prev: Hash,
    fresh: &'a [Hash],
    hidden: Input<'a>,
}

impl View<'_> {
    fn visit(&mut self, a: u64, e: u64, changes: &[Edit]) -> (Option<Cell>, Cell) {
        if e <= self.old && changes.is_empty() {
            let v = if a == 0 && e == self.old {
                self.prev
            } else {
                self.hidden.hash()
            };
            return (Some((e - a, v)), (e - a, v));
        }
        if e == a + 1 {
            if a < self.old {
                assert!(changes.len() == 1 && changes[0].at == a);
                return (Some((1, changes[0].before)), (1, changes[0].after));
            }
            assert!(changes.is_empty());
            return (
                None,
                (1, self.fresh[usize::try_from(a - self.old).unwrap()]),
            );
        }
        let k = self.g.split(a, e);
        let i = changes.partition_point(|v| v.at < k);
        let (x, xx) = self.visit(a, k, &changes[..i]);
        let (y, yy) = self.visit(k, e, &changes[i..]);
        (
            match (x, y) {
                (Some(l), Some(r)) => Some(join(l, r)),
                (l, r) => l.or(r),
            },
            join(xx, yy),
        )
    }

    fn root(mut self, n: u64, changes: &[Edit]) -> Hash {
        let (old, new) = self.visit(0, n, changes);
        assert!(
            old == (if self.old == 0 {
                None
            } else {
                Some((self.old, self.prev))
            }) && new.0 == n
        );
        self.hidden.done();
        new.1
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"AVomin01");
    let program = r.hash();
    let base = r.hash();
    let step = r.hash();
    let bh = r.hash();
    let source = r.byte();
    assert!(source <= 1);
    let endorsement = r.field();
    env::verify(
        Digest::from(if source == 0 { base } else { step }),
        endorsement,
    )
    .unwrap();
    let inner = if source == 0 {
        endorsement
    } else {
        let mut p = Input(endorsement);
        assert_eq!(p.take(8), b"AVlive01");
        assert_eq!((p.hash(), p.hash(), p.hash()), (step, base, bh));
        p.0
    };
    let now = original(inner, bh);
    let parent = r.field();
    let (old, normal, omega) = if parent.is_empty() {
        (0, [0; 32], [0; 32])
    } else {
        env::verify(Digest::from(program), parent).unwrap();
        let mut q = Input(parent);
        assert_eq!(q.take(8), b"AVomega1");
        assert_eq!(
            (q.hash(), q.hash(), q.hash(), q.hash()),
            (program, base, step, bh)
        );
        let previous = original(q.field(), bh);
        let prior = q.hash();
        q.done();
        assert!(
            now.policy == previous.policy && now.era > previous.era && now.size > previous.size
        );
        (previous.count, previous.normal, prior)
    };
    let c = r.u32();
    assert!(u64::from(c) <= old && old <= now.count);
    let mut edits = Vec::new();
    let mut previous = None;
    for _ in 0..c {
        let at = r.u64();
        assert!(at < old && previous.is_none_or(|p| p < at));
        previous = Some(at);
        edits.push(Edit {
            at,
            before: r.hash(),
            after: r.hash(),
        });
    }
    let fresh = (old..now.count).map(|_| r.hash()).collect::<Vec<_>>();
    let alpha = View {
        g: age::Geometry::new(now.count, limits::CAPACITY),
        old,
        prev: normal,
        fresh: &fresh,
        hidden: Input(r.field()),
    };
    assert_eq!(alpha.root(now.count, &edits), now.normal);
    let beta = View {
        g: age::Geometry::new(now.count, &omega_capacity()),
        old,
        prev: omega,
        fresh: &fresh,
        hidden: Input(r.field()),
    };
    let root = beta.root(now.count, &edits);
    r.done();
    let mut out = b"AVomega1".to_vec();
    out.extend(program);
    out.extend(base);
    out.extend(step);
    out.extend(bh);
    out.extend((inner.len() as u32).to_be_bytes());
    out.extend(inner);
    out.extend(root);
    env::commit_slice(&out);
}
