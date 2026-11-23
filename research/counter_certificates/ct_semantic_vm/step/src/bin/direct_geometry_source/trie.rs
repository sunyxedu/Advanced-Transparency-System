//! Causal mutable geometry Patricia. A batch marks old search paths and hashes each changed native fork once.
use super::{h, hash, Hash};
type Ref = (u64, Hash);
#[derive(Clone, Copy)]
struct Node {
    key: Hash,
    bit: i16,
    left: usize,
    right: usize,
    epoch: u32,
    groups: u32,
    chain: Hash,
    dirty: bool,
    value: Ref,
}
fn side(k: &Hash, b: u8) -> bool {
    k[(b / 8) as usize] >> (7 - b % 8) & 1 != 0
}
fn different(a: &Hash, b: &Hash) -> u8 {
    for i in 0..32 {
        if a[i] != b[i] {
            return (i * 8 + (a[i] ^ b[i]).leading_zeros() as usize) as u8;
        }
    }
    panic!("identical leaf keys")
}
pub struct Trie {
    nodes: Vec<Node>,
    root: usize,
    empty: Hash,
    initial: Hash,
}
impl Trie {
    pub fn new() -> Self {
        Self {
            nodes: vec![],
            root: 0,
            empty: hash(b"GKempty1"),
            initial: hash(b"GKstart1"),
        }
    }
    fn leaf(&mut self, key: Hash) -> usize {
        let i = self.nodes.len();
        self.nodes.push(Node {
            key,
            bit: -1,
            left: 0,
            right: 0,
            epoch: 0,
            groups: 0,
            chain: self.initial,
            dirty: false,
            value: (1, [0; 32]),
        });
        i
    }
    fn update(&mut self, i: usize, e: u32, f: u64, l: u64, n: u64) {
        let y = &mut self.nodes[i];
        assert!(y.bit < 0 && y.epoch < e);
        y.epoch = e;
        y.groups = y.groups.checked_add(1).unwrap();
        y.chain = h(
            b"GKadd001",
            &[
                &y.chain,
                &e.to_be_bytes(),
                &f.to_be_bytes(),
                &l.to_be_bytes(),
                &n.to_be_bytes(),
            ],
        );
        y.value = (
            1,
            h(b"GKleaf01", &[&y.key, &y.groups.to_be_bytes(), &y.chain]),
        );
    }
    pub fn add(&mut self, key: Hash, e: u32, f: u64, l: u64, n: u64) {
        if self.nodes.is_empty() {
            self.root = self.leaf(key);
            self.update(self.root, e, f, l, n);
            return;
        }
        let mut i = self.root;
        let mut path = Vec::new();
        while self.nodes[i].bit >= 0 {
            path.push(i);
            let v = self.nodes[i];
            i = if side(&key, v.bit as u8) {
                v.right
            } else {
                v.left
            };
        }
        if self.nodes[i].key == key {
            for a in path {
                self.nodes[a].dirty = true;
            }
            self.update(i, e, f, l, n);
            return;
        }
        let bit = different(&self.nodes[i].key, &key);
        let mut root = self.root;
        let mut parent = None;
        for a in path {
            if self.nodes[a].bit >= i16::from(bit) {
                break;
            }
            self.nodes[a].dirty = true;
            let dir = side(&key, self.nodes[a].bit as u8);
            root = if dir {
                self.nodes[a].right
            } else {
                self.nodes[a].left
            };
            parent = Some((a, dir));
        }
        let fresh = self.leaf(key);
        self.update(fresh, e, f, l, n);
        let index = self.nodes.len();
        let (left, right) = if side(&key, bit) {
            (root, fresh)
        } else {
            (fresh, root)
        };
        self.nodes.push(Node {
            key,
            bit: i16::from(bit),
            left,
            right,
            epoch: 0,
            groups: 0,
            chain: [0; 32],
            dirty: true,
            value: (0, [0; 32]),
        });
        if let Some((a, dir)) = parent {
            if dir {
                self.nodes[a].right = index
            } else {
                self.nodes[a].left = index
            }
        } else {
            self.root = index;
        }
    }
    pub fn root(&mut self) -> Ref {
        if self.nodes.is_empty() {
            return (0, self.empty);
        }
        let mut todo = vec![(self.root, false)];
        while let Some((i, finish)) = todo.pop() {
            let v = self.nodes[i];
            if !v.dirty {
                continue;
            }
            if !finish {
                todo.push((i, true));
                todo.push((v.left, false));
                todo.push((v.right, false));
                continue;
            }
            let (l, r) = (self.nodes[v.left].value, self.nodes[v.right].value);
            let digest = h(
                b"GKfork01",
                &[
                    &[v.bit as u8],
                    &l.0.to_be_bytes(),
                    &l.1,
                    &r.0.to_be_bytes(),
                    &r.1,
                ],
            );
            self.nodes[i].value = (l.0.checked_add(r.0).unwrap(), digest);
            self.nodes[i].dirty = false;
        }
        self.nodes[self.root].value
    }
}
