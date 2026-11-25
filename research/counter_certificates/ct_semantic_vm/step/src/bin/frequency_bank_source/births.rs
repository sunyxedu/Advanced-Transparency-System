use std::{collections::BTreeSet, rc::Rc};

type Tree = Rc<Branch>;

struct Branch {
    head: Head,
    children: Option<(Tree, Tree)>,
}

fn fork(tree: &Tree) -> (Tree, Tree) {
    tree.children.as_ref().unwrap().clone()
}

pub struct Births<'a> {
    hashes: Hashes<'a>,
    old: BTreeSet<u32>,
    root: Option<Tree>,
    value: Hash,
    empty: Hash,
}

impl<'a> Births<'a> {
    pub fn new(names: Vec<&'a [u8]>) -> Self {
        Self {
            hashes: Hashes::new(names),
            old: BTreeSet::new(),
            root: None,
            value: hash(b"IncBorn1"),
            empty: hash(b"ATS-sort-empty-v1\0"),
        }
    }

    fn make(&mut self, a: Tree, b: Tree) -> Tree {
        assert!(a.head.height.abs_diff(b.head.height) <= 1);
        Rc::new(Branch {
            head: self.hashes.parent(a.head, b.head),
            children: Some((a, b)),
        })
    }

    fn fresh(&mut self, keys: &[u32]) -> Tree {
        if keys.len() == 1 {
            return Rc::new(Branch {
                head: self.hashes.leaf((keys[0], 0), self.value),
                children: None,
            });
        }
        let (l, r) = keys.split_at(keys.len() / 2);
        let a = self.fresh(l);
        let b = self.fresh(r);
        self.make(a, b)
    }

    fn balance(&mut self, a: Tree, b: Tree) -> Tree {
        assert!(a.head.height.abs_diff(b.head.height) <= 2);
        if a.head.height > b.head.height + 1 {
            let (l, r) = fork(&a);
            if l.head.height >= r.head.height {
                let end = self.make(r, b);
                return self.make(l, end);
            }
            let (rl, rr) = fork(&r);
            let first = self.make(l, rl);
            let last = self.make(rr, b);
            return self.make(first, last);
        }
        if b.head.height > a.head.height + 1 {
            let (l, r) = fork(&b);
            if r.head.height >= l.head.height {
                let start = self.make(a, l);
                return self.make(start, r);
            }
            let (ll, lr) = fork(&l);
            let first = self.make(a, ll);
            let last = self.make(lr, r);
            return self.make(first, last);
        }
        self.make(a, b)
    }

    fn join(&mut self, a: Tree, b: Tree) -> Tree {
        if a.head.height > b.head.height + 1 {
            let (l, r) = fork(&a);
            let last = self.join(r, b);
            return self.balance(l, last);
        }
        if b.head.height > a.head.height + 1 {
            let (l, r) = fork(&b);
            let first = self.join(a, l);
            return self.balance(first, r);
        }
        self.make(a, b)
    }

    fn split(&mut self, tree: Tree, at: u32) -> (Option<Tree>, Option<Tree>) {
        if tree.head.hi.0 <= at {
            return (Some(tree), None);
        }
        if tree.head.lo.0 > at {
            return (None, Some(tree));
        }
        let (l, r) = fork(&tree);
        if at < r.head.lo.0 {
            let (x, y) = self.split(l, at);
            return (x, Some(if let Some(y) = y { self.join(y, r) } else { r }));
        }
        let (x, y) = self.split(r, at);
        (Some(if let Some(x) = x { self.join(l, x) } else { l }), y)
    }

    fn partition(&mut self, tree: Tree, ends: &[u32], result: &mut Vec<Tree>) {
        assert!(!ends.is_empty());
        if ends.len() == 1 {
            assert_eq!(tree.head.hi.0, ends[0]);
            result.push(tree);
            return;
        }
        let m = ends.len() / 2;
        let (a, b) = self.split(tree, ends[m - 1]);
        self.partition(a.unwrap(), &ends[..m], result);
        self.partition(b.unwrap(), &ends[m..], result);
    }

    pub fn update(&mut self, keys: &[u32]) -> Hash {
        if !keys.is_empty() {
            let mut runs: Vec<(bool, u32)> = Vec::new();
            let mut prior_old = None;
            for &k in keys {
                assert!(!self.old.contains(&k));
                let prev = self.old.range(..k).next_back().copied();
                if prev != prior_old {
                    runs.push((false, prev.unwrap()));
                    prior_old = prev;
                }
                if let Some((true, end)) = runs.last_mut() {
                    *end = k;
                } else {
                    runs.push((true, k));
                }
            }
            if self.old.last().copied() != prior_old {
                runs.push((false, *self.old.last().unwrap()));
            }
            let ends: Vec<_> = runs
                .iter()
                .filter_map(|&(fresh, k)| (!fresh).then_some(k))
                .collect();
            let mut earlier = Vec::new();
            if let Some(root) = self.root.take() {
                self.partition(root, &ends, &mut earlier);
            }
            let mut earlier = earlier.into_iter();
            let mut remaining = keys;
            let mut parts = Vec::with_capacity(runs.len());
            for (fresh, end) in runs {
                if fresh {
                    let n = remaining.partition_point(|k| *k <= end);
                    parts.push(self.fresh(&remaining[..n]));
                    remaining = &remaining[n..];
                } else {
                    parts.push(earlier.next().unwrap());
                }
            }
            assert!(earlier.next().is_none() && remaining.is_empty());
            while parts.len() > 1 {
                let mut next = Vec::with_capacity(parts.len().div_ceil(2));
                let mut children = parts.into_iter();
                while let Some(a) = children.next() {
                    next.push(if let Some(b) = children.next() {
                        self.join(a, b)
                    } else {
                        a
                    });
                }
                parts = next;
            }
            self.root = parts.pop();
            self.old.extend(keys.iter().copied());
        }
        self.root
            .as_ref()
            .map_or(self.empty, |tree| tree.head.digest)
    }
}
