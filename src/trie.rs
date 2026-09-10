//! A canonical 256-bit sparse Merkle tree, stored with compressed paths.
//! Compression affects storage only: verification always uses 256 binary levels.
use crate::{
    Result, ensure,
    hash::{self, Hash},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub key: Hash,
    pub count: u64,
    pub chain: Hash,
}

impl Head {
    pub fn hash(&self) -> Hash {
        hash::tagged(
            b"map-leaf",
            &[&self.key, &self.count.to_be_bytes(), &self.chain],
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sibling {
    /// Root is depth 0; the final branch is depth 255.
    pub depth: u16,
    pub hash: Hash,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MapProof {
    pub head: Option<Head>,
    /// Non-default siblings only, strictly increasing in depth.
    pub siblings: Vec<Sibling>,
}

fn bit(key: &Hash, depth: u16) -> bool {
    key[depth as usize / 8] & (0x80 >> (depth % 8)) != 0
}

fn divergence(a: &Hash, b: &Hash, from: u16, to: u16) -> u16 {
    (from..to).find(|&d| bit(a, d) != bit(b, d)).unwrap_or(to)
}

fn branch(left: &Hash, right: &Hash) -> Hash {
    hash::tagged(b"map-node", &[left, right])
}

fn empty_hashes() -> &'static [Hash; 257] {
    static EMPTY: std::sync::OnceLock<[Hash; 257]> = std::sync::OnceLock::new();
    EMPTY.get_or_init(|| {
        let mut out = [[0; 32]; 257];
        out[256] = hash::tagged(b"map-empty", &[]);
        for d in (0..256).rev() {
            out[d] = branch(&out[d + 1], &out[d + 1]);
        }
        out
    })
}

pub(crate) fn empty_root() -> Hash {
    empty_hashes()[0]
}

fn lift(mut root: Hash, key: &Hash, from: u16, to: u16) -> Hash {
    for d in (to..from).rev() {
        let empty = &empty_hashes()[d as usize + 1];
        root = if bit(key, d) {
            branch(empty, &root)
        } else {
            branch(&root, empty)
        };
    }
    root
}

#[derive(Debug)]
enum Kind {
    Leaf(Head),
    Fork {
        left: Box<Node>,
        right: Box<Node>,
        left_hash: Hash,
        right_hash: Hash,
    },
}

#[derive(Debug)]
struct Node {
    key: Hash,
    depth: u16,
    hash: Hash,
    kind: Kind,
}

impl Node {
    fn leaf(head: Head) -> Box<Self> {
        Box::new(Self {
            key: head.key,
            depth: 256,
            hash: head.hash(),
            kind: Kind::Leaf(head),
        })
    }

    fn fork(depth: u16, left: Box<Self>, right: Box<Self>) -> Box<Self> {
        let left_hash = left.at(depth + 1);
        let right_hash = right.at(depth + 1);
        Self::cached_fork(depth, left, right, left_hash, right_hash)
    }

    fn cached_fork(
        depth: u16,
        left: Box<Self>,
        right: Box<Self>,
        left_hash: Hash,
        right_hash: Hash,
    ) -> Box<Self> {
        Box::new(Self {
            key: left.key,
            depth,
            hash: branch(&left_hash, &right_hash),
            kind: Kind::Fork {
                left,
                right,
                left_hash,
                right_hash,
            },
        })
    }

    fn at(&self, depth: u16) -> Hash {
        lift(self.hash, &self.key, self.depth, depth)
    }

    fn insert(self: Box<Self>, head: Head, from: u16) -> Box<Self> {
        let difference = divergence(&self.key, &head.key, from, self.depth);
        if difference < self.depth {
            return if bit(&head.key, difference) {
                Self::fork(difference, self, Self::leaf(head))
            } else {
                Self::fork(difference, Self::leaf(head), self)
            };
        }
        match self.kind {
            Kind::Leaf(_) => Self::leaf(head),
            Kind::Fork {
                left,
                right,
                left_hash,
                right_hash,
            } => {
                if bit(&head.key, self.depth) {
                    let right = right.insert(head, self.depth + 1);
                    let right_hash = right.at(self.depth + 1);
                    Self::cached_fork(self.depth, left, right, left_hash, right_hash)
                } else {
                    let left = left.insert(head, self.depth + 1);
                    let left_hash = left.at(self.depth + 1);
                    Self::cached_fork(self.depth, left, right, left_hash, right_hash)
                }
            }
        }
    }

    fn prove(&self, key: &Hash, proof: &mut MapProof, from: u16) {
        let difference = divergence(&self.key, key, from, self.depth);
        if difference < self.depth {
            proof.siblings.push(Sibling {
                depth: difference,
                hash: self.at(difference + 1),
            });
            return;
        }
        match &self.kind {
            Kind::Leaf(head) => proof.head = Some(*head),
            Kind::Fork {
                left,
                right,
                left_hash,
                right_hash,
            } => {
                let (next, sibling) = if bit(key, self.depth) {
                    (right, left_hash)
                } else {
                    (left, right_hash)
                };
                proof.siblings.push(Sibling {
                    depth: self.depth,
                    hash: *sibling,
                });
                next.prove(key, proof, self.depth + 1);
            }
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Map {
    root: Option<Box<Node>>,
}

impl Map {
    pub fn root(&self) -> Hash {
        self.root.as_ref().map_or_else(empty_root, |n| n.at(0))
    }
    pub fn insert(&mut self, head: Head) {
        self.root = Some(
            self.root
                .take()
                .map_or_else(|| Node::leaf(head), |n| n.insert(head, 0)),
        );
    }
    pub fn prove(&self, key: &Hash) -> MapProof {
        let mut proof = MapProof::default();
        if let Some(root) = &self.root {
            root.prove(key, &mut proof, 0);
        }
        proof
    }
}

fn root_from_leaf(key: &Hash, leaf: Hash, proof: &MapProof) -> Result<Hash> {
    ensure(proof.siblings.len() <= 256, "oversized map proof")?;
    let mut previous = None;
    for sibling in &proof.siblings {
        ensure(sibling.depth < 256, "invalid sibling depth")?;
        ensure(
            previous.is_none_or(|d| d < sibling.depth),
            "unordered or duplicate sibling",
        )?;
        ensure(
            sibling.hash != empty_hashes()[sibling.depth as usize + 1],
            "noncanonical empty sibling",
        )?;
        previous = Some(sibling.depth);
    }
    let mut siblings = proof.siblings.iter().rev().peekable();
    let mut root = leaf;
    for d in (0..256u16).rev() {
        let sibling = if siblings.peek().is_some_and(|s| s.depth == d) {
            siblings.next().expect("sibling exists").hash
        } else {
            empty_hashes()[d as usize + 1]
        };
        root = if bit(key, d) {
            branch(&sibling, &root)
        } else {
            branch(&root, &sibling)
        };
    }
    Ok(root)
}

pub fn verify(root: &Hash, key: &Hash, proof: &MapProof) -> Result<()> {
    let leaf = if let Some(head) = proof.head {
        ensure(head.key == *key && head.count > 0, "invalid map head")?;
        head.hash()
    } else {
        empty_hashes()[256]
    };
    ensure(
        root_from_leaf(key, leaf, proof)? == *root,
        "map root mismatch",
    )
}

/// Verify the old leaf, then replace exactly that leaf under the same path.
pub(crate) fn updated_root(old: &Hash, head: Head, proof: &MapProof) -> Result<Hash> {
    verify(old, &head.key, proof)?;
    ensure(head.count > 0, "invalid new head")?;
    root_from_leaf(&head.key, head.hash(), proof)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Slow independent full-depth tree definition, with no path compression.
    fn reference(heads: &[Head], depth: u16) -> Hash {
        if heads.is_empty() {
            return empty_hashes()[depth as usize];
        }
        if depth == 256 {
            assert_eq!(heads.len(), 1);
            return heads[0].hash();
        }
        let (left, right): (Vec<_>, Vec<_>) =
            heads.iter().copied().partition(|h| !bit(&h.key, depth));
        branch(&reference(&left, depth + 1), &reference(&right, depth + 1))
    }

    #[test]
    fn compressed_storage_matches_full_sparse_tree() {
        let mut map = Map::default();
        let mut heads = Vec::new();
        // Includes long common prefixes, last-bit differences, and root splits.
        for i in 0..32u8 {
            let mut key = [0; 32];
            key[31] = i / 2;
            key[0] = (i % 2) * 128;
            let head = Head {
                key,
                count: 1,
                chain: [i; 32],
            };
            let proof = map.prove(&key);
            assert_eq!(updated_root(&map.root(), head, &proof).unwrap(), {
                map.insert(head);
                map.root()
            });
            heads.push(head);
            assert_eq!(map.root(), reference(&heads, 0));
        }
        for head in &heads {
            verify(&map.root(), &head.key, &map.prove(&head.key)).unwrap();
        }
        for key in [[1; 32], [255; 32], [0x80; 32]] {
            let proof = map.prove(&key);
            assert!(proof.head.is_none());
            verify(&map.root(), &key, &proof).unwrap();
        }
    }

    #[test]
    fn full_depth_paths_remain_valid_after_leaf_updates() {
        let mut map = Map::default();
        let mut heads = vec![Head {
            key: [0; 32],
            count: 1,
            chain: [0; 32],
        }];
        map.insert(heads[0]);
        // One sibling at every depth exercises the maximum valid proof length.
        for depth in (0..256usize).rev() {
            let mut key = [0; 32];
            key[depth / 8] = 0x80 >> (depth % 8);
            let head = Head {
                key,
                count: 1,
                chain: [depth as u8; 32],
            };
            heads.push(head);
            map.insert(head);
        }
        assert_eq!(map.root(), reference(&heads, 0));
        let proof = map.prove(&[0; 32]);
        assert_eq!(proof.siblings.len(), 256);
        verify(&map.root(), &[0; 32], &proof).unwrap();

        for index in [0, 1, 256] {
            let mut head = heads[index];
            let before = map.prove(&head.key);
            head.count += 1;
            head.chain = [42; 32];
            let expected = updated_root(&map.root(), head, &before).unwrap();
            map.insert(head);
            heads[index] = head;
            assert_eq!(map.root(), expected);
            assert_eq!(map.root(), reference(&heads, 0));
        }
        for head in &heads {
            verify(&map.root(), &head.key, &map.prove(&head.key)).unwrap();
        }
    }
}
