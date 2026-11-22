use crate::wire::{h, hash, Hash};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub Hash, pub u64);

#[derive(Clone, Copy)]
pub struct Root {
    pub count: u64,
    pub digest: Hash,
}

impl Root {
    fn join(a: Self, b: Self) -> Self {
        Self {
            count: a.count.checked_add(b.count).unwrap(),
            digest: h(
                b"ASbranch",
                &[
                    &a.count.to_be_bytes(),
                    &a.digest,
                    &b.count.to_be_bytes(),
                    &b.digest,
                ],
            ),
        }
    }

    fn page(rows: &[Self]) -> Self {
        match rows {
            [a] => *a,
            [a, b] => Self::join(*a, *b),
            [a, b, c] => Self::join(Self::join(*a, *b), *c),
            [a, b, c, d] => Self::join(Self::join(*a, *b), Self::join(*c, *d)),
            _ => panic!("invalid published four-way page"),
        }
    }
}

enum Cells {
    Data(Vec<(Key, Root)>),
    Branch(Vec<Page>),
}

struct Page {
    first: Key,
    cells: Cells,
    cached: Option<Root>,
}

impl Page {
    fn data(rows: Vec<(Key, Root)>) -> Self {
        Self {
            first: rows[0].0,
            cells: Cells::Data(rows),
            cached: None,
        }
    }

    fn branch(rows: Vec<Page>) -> Self {
        Self {
            first: rows[0].first,
            cells: Cells::Branch(rows),
            cached: None,
        }
    }

    fn insert(&mut self, k: Key, value: Root) -> Option<Page> {
        self.cached = None;
        self.first = self.first.min(k);
        match &mut self.cells {
            Cells::Data(rows) => {
                let i = rows
                    .binary_search_by_key(&k, |r| r.0)
                    .expect_err("duplicate sorted occurrence");
                rows.insert(i, (k, value));
                (rows.len() == 5).then(|| Self::data(rows.split_off(2)))
            }
            Cells::Branch(rows) => {
                let i = rows.partition_point(|r| r.first <= k).saturating_sub(1);
                if let Some(right) = rows[i].insert(k, value) {
                    rows.insert(i + 1, right);
                }
                (rows.len() == 5).then(|| Self::branch(rows.split_off(2)))
            }
        }
    }

    fn root(&mut self) -> Root {
        if let Some(v) = self.cached {
            return v;
        }
        let refs: Vec<_> = match &mut self.cells {
            Cells::Data(rows) => rows.iter().map(|r| r.1).collect(),
            Cells::Branch(rows) => rows.iter_mut().map(Page::root).collect(),
        };
        let value = Root::page(&refs);
        self.cached = Some(value);
        value
    }
}

#[derive(Default)]
pub struct Directory(Option<Page>);

impl Directory {
    pub fn append_frame(&mut self, rows: &mut [(Key, Hash)]) {
        rows.sort_unstable_by_key(|r| r.0);
        for &(k, raw) in rows.iter() {
            let value = Root {
                count: 1,
                digest: h(&[0], &[b"BHentry1", &k.0, &k.1.to_be_bytes(), &raw]),
            };
            match &mut self.0 {
                None => self.0 = Some(Page::data(vec![(k, value)])),
                Some(root) => {
                    if let Some(right) = root.insert(k, value) {
                        let left = self.0.take().unwrap();
                        self.0 = Some(Page::branch(vec![left, right]));
                    }
                }
            }
        }
    }

    pub fn root(&mut self) -> Root {
        self.0.as_mut().map(Page::root).unwrap_or_else(|| Root {
            count: 0,
            digest: hash(b""),
        })
    }
}
