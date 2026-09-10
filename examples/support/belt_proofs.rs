//! Historical proof reference for the published belt topology. This is benchmark
//! support, not a new ATS construction or an interoperable MMB wire protocol.
use super::belt::Belt;
use ats::{
    Error, Result,
    hash::{self, Hash},
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

const MAX_SIZE: u64 = u64::MAX / 8 - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub size: u64,
    pub root: Hash,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InclusionProof {
    pub siblings: Vec<Hash>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConsistencyProof {
    pub nodes: Vec<Hash>,
}

fn require(ok: bool, message: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(Error(message)) }
}

fn validate(cp: &Checkpoint) -> Result<()> {
    require(cp.size <= MAX_SIZE, "belt checkpoint size limit")?;
    require(
        cp.size != 0 || cp.root == hash::empty_log(),
        "invalid empty belt root",
    )
}

// Shape equality is exact, with no cryptographic hash or prover-selected labels.
// IDs 0..64 describe perfect trees; other IDs intern ordered child-shape pairs.
#[derive(Default)]
struct Shapes {
    pairs: HashMap<(usize, usize), usize>,
}

impl Shapes {
    fn join(&mut self, left: usize, right: usize) -> usize {
        if left < 63 && left == right {
            return left + 1;
        }
        let next = 64 + self.pairs.len();
        *self.pairs.entry((left, right)).or_insert(next)
    }
}

#[derive(Clone, Copy, Debug)]
struct Node {
    start: u64,
    end: u64,
    shape: usize,
    children: Option<(usize, usize)>,
}

impl Node {
    fn key(self) -> (u64, u64, usize) {
        (self.start, self.end, self.shape)
    }
}

struct Topology {
    nodes: Vec<Node>,
    peaks: Vec<(u64, u64)>,
    upper: HashSet<(u64, u64, usize)>,
    root: usize,
}

impl Topology {
    fn new(size: u64, shapes: &mut Shapes) -> Result<Self> {
        require(
            size > 0 && size <= MAX_SIZE,
            "invalid nonempty belt topology size",
        )?;
        let count = (size + 1).ilog2() as usize;
        let mut tree = Self {
            nodes: Vec::with_capacity(3 * count),
            peaks: Vec::with_capacity(count),
            upper: HashSet::new(),
            root: 0,
        };
        let mut peak_ids = Vec::with_capacity(count);
        let mut start = 0;
        for position in (0..count).rev() {
            let height = position + (((size + 1) >> position) & 1) as usize;
            let end = start + (1u64 << height);
            let id = tree.push(Node {
                start,
                end,
                shape: height,
                children: None,
            });
            peak_ids.push(id);
            tree.peaks.push((start, end));
            start = end;
        }
        require(start == size, "belt height decomposition mismatch")?;
        let mut ranges = Vec::new();
        let mut range = peak_ids[0];
        for i in 1..count {
            let previous = tree.nodes[peak_ids[i - 1]].shape;
            let current = tree.nodes[peak_ids[i]].shape;
            let split =
                previous - current == 2 || (i > 1 && tree.nodes[peak_ids[i - 2]].shape == previous);
            if split {
                ranges.push(range);
                range = peak_ids[i];
            } else {
                range = tree.join(range, peak_ids[i], shapes);
            }
        }
        ranges.push(range);
        let mut root = ranges[0];
        for range in ranges.into_iter().skip(1) {
            root = tree.join(root, range, shapes);
        }
        tree.root = root;
        Ok(tree)
    }

    fn push(&mut self, node: Node) -> usize {
        let id = self.nodes.len();
        self.upper.insert(node.key());
        self.nodes.push(node);
        id
    }

    fn join(&mut self, left: usize, right: usize, shapes: &mut Shapes) -> usize {
        let a = self.nodes[left];
        let b = self.nodes[right];
        debug_assert_eq!(a.end, b.start);
        self.push(Node {
            start: a.start,
            end: b.end,
            shape: shapes.join(a.shape, b.shape),
            children: Some((left, right)),
        })
    }

    fn children(&mut self, id: usize) -> Result<(usize, usize)> {
        let node = self.nodes[id];
        if let Some(children) = node.children {
            return Ok(children);
        }
        require(node.shape > 0 && node.shape < 64, "cannot open belt leaf")?;
        let middle = node.start + (1u64 << (node.shape - 1));
        let left = self.nodes.len();
        self.nodes.push(Node {
            start: node.start,
            end: middle,
            shape: node.shape - 1,
            children: None,
        });
        let right = self.nodes.len();
        self.nodes.push(Node {
            start: middle,
            end: node.end,
            shape: node.shape - 1,
            children: None,
        });
        self.nodes[id].children = Some((left, right));
        Ok((left, right))
    }

    fn path(&mut self, index: u64) -> Result<Vec<(usize, bool)>> {
        require(
            index < self.nodes[self.root].end,
            "belt inclusion index out of range",
        )?;
        let mut id = self.root;
        let mut path = Vec::new();
        while self.nodes[id].end - self.nodes[id].start > 1 {
            let (left, right) = self.children(id)?;
            if index < self.nodes[right].start {
                path.push((right, false));
                id = left;
            } else {
                path.push((left, true));
                id = right;
            }
        }
        path.reverse();
        Ok(path)
    }

    fn contains(&self, node: Node, cursor: &mut usize) -> bool {
        if self.upper.contains(&node.key()) {
            return true;
        }
        while *cursor < self.peaks.len() && self.peaks[*cursor].1 <= node.start {
            *cursor += 1;
        }
        if node.shape >= 64 || *cursor == self.peaks.len() {
            return false;
        }
        let (start, end) = self.peaks[*cursor];
        start <= node.start && node.end <= end && node.start % (node.end - node.start) == 0
    }
}

fn shared_cut(old: &Topology, new: &mut Topology, preserved: u64) -> Result<Vec<usize>> {
    fn visit(
        old: &Topology,
        new: &mut Topology,
        id: usize,
        m: u64,
        cursor: &mut usize,
        out: &mut Vec<usize>,
    ) -> Result<()> {
        let node = new.nodes[id];
        if node.start >= m || (node.end <= m && old.contains(node, cursor)) {
            out.push(id);
        } else {
            let (left, right) = new.children(id)?;
            visit(old, new, left, m, cursor, out)?;
            visit(old, new, right, m, cursor, out)?;
        }
        Ok(())
    }
    let mut out = Vec::new();
    visit(old, new, new.root, preserved, &mut 0, &mut out)?;
    Ok(out)
}

struct Hashes<'a> {
    belt: &'a Belt,
    cached: HashMap<(u64, u64), Hash>,
}

impl<'a> Hashes<'a> {
    fn new(belt: &'a Belt, size: u64) -> Self {
        let cached = if size == belt.len() {
            belt.current_bag_hashes()
                .into_iter()
                .map(|(a, b, h)| ((a, b), h))
                .collect()
        } else {
            HashMap::new()
        };
        Self { belt, cached }
    }

    fn get(&mut self, tree: &Topology, id: usize) -> Result<Hash> {
        let node = tree.nodes[id];
        if let Some(hash) = self.cached.get(&(node.start, node.end)) {
            return Ok(*hash);
        }
        let hash = if let Some((left, right)) = node.children {
            // A perfect shape may be a bagging join before its physical mountain
            // node exists. Its stored children keep this case well-defined.
            hash::branch(&self.get(tree, left)?, &self.get(tree, right)?)
        } else {
            self.belt.mountain_hash(node.start, node.shape as u32)?
        };
        self.cached.insert((node.start, node.end), hash);
        Ok(hash)
    }
}

impl Belt {
    pub fn checkpoint_at(&self, size: u64) -> Result<Checkpoint> {
        require(
            size <= self.len() && size <= MAX_SIZE,
            "future belt checkpoint",
        )?;
        let root = if size == self.len() {
            self.root()
        } else if size == 0 {
            hash::empty_log()
        } else {
            let tree = Topology::new(size, &mut Shapes::default())?;
            Hashes::new(self, size).get(&tree, tree.root)?
        };
        Ok(Checkpoint { size, root })
    }

    pub fn prove_inclusion(&self, index: u64, size: u64) -> Result<InclusionProof> {
        require(
            index < size && size <= self.len() && size <= MAX_SIZE,
            "invalid belt inclusion range",
        )?;
        let mut tree = Topology::new(size, &mut Shapes::default())?;
        let path = tree.path(index)?;
        let mut hashes = Hashes::new(self, size);
        let siblings = path
            .into_iter()
            .map(|(id, _)| hashes.get(&tree, id))
            .collect::<Result<_>>()?;
        Ok(InclusionProof { siblings })
    }

    pub fn prove_consistency(&self, old: u64, new: u64) -> Result<ConsistencyProof> {
        require(
            old <= new && new <= self.len() && new <= MAX_SIZE,
            "invalid belt consistency range",
        )?;
        if old == 0 || old == new {
            return Ok(ConsistencyProof::default());
        }
        let mut shapes = Shapes::default();
        let a = Topology::new(old, &mut shapes)?;
        let mut b = Topology::new(new, &mut shapes)?;
        let cut = shared_cut(&a, &mut b, old)?;
        let mut hashes = Hashes::new(self, new);
        let nodes = cut
            .into_iter()
            .map(|id| hashes.get(&b, id))
            .collect::<Result<_>>()?;
        Ok(ConsistencyProof { nodes })
    }
}

pub fn verify_inclusion(
    cp: &Checkpoint,
    index: u64,
    record: &[u8],
    proof: &InclusionProof,
) -> Result<()> {
    validate(cp)?;
    require(index < cp.size, "belt inclusion index out of range")?;
    let mut tree = Topology::new(cp.size, &mut Shapes::default())?;
    let path = tree.path(index)?;
    require(
        path.len() == proof.siblings.len(),
        "noncanonical belt inclusion length",
    )?;
    let root = path.into_iter().zip(&proof.siblings).fold(
        hash::leaf(record),
        |root, ((_, left), sibling)| {
            if left {
                hash::branch(sibling, &root)
            } else {
                hash::branch(&root, sibling)
            }
        },
    );
    require(root == cp.root, "belt inclusion root mismatch")
}

fn close(tree: &mut Topology, id: usize, cut: &[(Node, Hash)], cursor: &mut usize) -> Result<Hash> {
    let node = tree.nodes[id];
    let (next, hash) = cut.get(*cursor).ok_or(Error("incomplete belt cut"))?;
    if node.key() == next.key() {
        *cursor += 1;
        return Ok(*hash);
    }
    require(
        node.start <= next.start && next.end <= node.end,
        "belt cut lies outside node",
    )?;
    let (left, right) = tree.children(id)?;
    let a = close(tree, left, cut, cursor)?;
    let b = close(tree, right, cut, cursor)?;
    Ok(hash::branch(&a, &b))
}

pub fn verify_consistency(
    old: &Checkpoint,
    new: &Checkpoint,
    proof: &ConsistencyProof,
) -> Result<()> {
    validate(old)?;
    validate(new)?;
    require(old.size <= new.size, "belt checkpoint rollback")?;
    if old.size == 0 || old.size == new.size {
        require(
            proof.nodes.is_empty(),
            "noncanonical empty or equal belt proof",
        )?;
        return require(old.size == 0 || old == new, "equal-size belt roots differ");
    }
    let mut shapes = Shapes::default();
    let mut a = Topology::new(old.size, &mut shapes)?;
    let mut b = Topology::new(new.size, &mut shapes)?;
    let cut = shared_cut(&a, &mut b, old.size)?;
    require(
        cut.len() == proof.nodes.len(),
        "noncanonical belt consistency length",
    )?;
    let labelled: Vec<_> = cut
        .into_iter()
        .zip(&proof.nodes)
        .map(|(id, h)| (b.nodes[id], *h))
        .collect();
    let prefix = labelled.partition_point(|(node, _)| node.end <= old.size);
    let mut consumed = 0;
    let root = a.root;
    let old_hash = close(&mut a, root, &labelled[..prefix], &mut consumed)?;
    require(
        consumed == prefix && old_hash == old.root,
        "old belt root mismatch",
    )?;
    consumed = 0;
    let root = b.root;
    let new_hash = close(&mut b, root, &labelled, &mut consumed)?;
    require(
        consumed == labelled.len() && new_hash == new.root,
        "new belt root mismatch",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent simulation: maintain a flat list of mountain hashes, find
    // merges by scanning, and rebuild both bagging layers from that list.
    fn reference_roots(records: &[Vec<u8>]) -> Vec<Hash> {
        let mut peaks: Vec<(u32, Hash)> = Vec::new();
        let mut roots = vec![hash::empty_log()];
        for record in records {
            peaks.push((0, hash::leaf(record)));
            if let Some(i) = (1..peaks.len())
                .rev()
                .find(|i| peaks[*i - 1].0 == peaks[*i].0)
            {
                let right = peaks.remove(i);
                peaks[i - 1] = (right.0 + 1, hash::branch(&peaks[i - 1].1, &right.1));
            }
            let mut ranges = Vec::new();
            let mut range = peaks[0].1;
            for i in 1..peaks.len() {
                if peaks[i - 1].0 - peaks[i].0 == 2 || (i > 1 && peaks[i - 2].0 == peaks[i - 1].0) {
                    ranges.push(range);
                    range = peaks[i].1;
                } else {
                    range = hash::branch(&range, &peaks[i].1);
                }
            }
            ranges.push(range);
            roots.push(
                ranges
                    .into_iter()
                    .reduce(|a, b| hash::branch(&a, &b))
                    .unwrap(),
            );
        }
        roots
    }

    fn block_hash(start: u64, height: u32) -> Hash {
        if height == 0 {
            return hash::leaf(&start.to_be_bytes());
        }
        hash::branch(
            &block_hash(start, height - 1),
            &block_hash(start + (1u64 << (height - 1)), height - 1),
        )
    }

    #[test]
    fn packed_archive_addresses_match_independent_perfect_trees() {
        let mut belt = Belt::default();
        assert!(belt.mountain_hash(0, 0).is_err());
        for n in 1..=4096u64 {
            belt.append(&(n - 1).to_be_bytes()).unwrap();
            assert_eq!(
                belt.mountain_hash(n - 1, 0).unwrap(),
                hash::leaf(&(n - 1).to_be_bytes())
            );
            if !(n + 1).is_power_of_two() {
                let height = (n + 1).trailing_zeros() + 1;
                let start = n + 1 - 3 * (1u64 << (height - 1));
                assert_eq!(
                    belt.mountain_hash(start, height).unwrap(),
                    block_hash(start, height),
                    "birth n={n}"
                );
            }
        }
        for height in 0..=12 {
            let width = 1u64 << height;
            for start in (0..4096).step_by(width as usize) {
                let birth = if height == 0 {
                    start + 1
                } else {
                    start + width + width / 2 - 1
                };
                if birth <= belt.len() {
                    assert_eq!(
                        belt.mountain_hash(start, height).unwrap(),
                        block_hash(start, height)
                    );
                } else {
                    assert!(belt.mountain_hash(start, height).is_err());
                }
            }
        }
        assert!(belt.mountain_hash(1, 1).is_err());
        assert!(belt.mountain_hash(u64::MAX, 0).is_err());
        assert!(belt.mountain_hash(0, 61).is_err());
        assert!(belt.mountain_hash(4096, 0).is_err());
    }

    #[test]
    fn all_small_historical_proofs_verify_without_the_server() {
        let records: Vec<_> = (0..129).map(|i| vec![(i % 7) as u8; i % 17]).collect();
        let expected = reference_roots(&records);
        let mut belt = Belt::default();
        for (i, record) in records.iter().enumerate() {
            belt.append(record).unwrap();
            assert_eq!(belt.root(), expected[i + 1]);
            let size = (i + 1) as u64;
            let tree = Topology::new(size, &mut Shapes::default()).unwrap();
            let mut live = Hashes::new(&belt, size);
            let mut archive = Hashes {
                belt: &belt,
                cached: HashMap::new(),
            };
            for id in 0..tree.nodes.len() {
                assert_eq!(
                    live.get(&tree, id).unwrap(),
                    archive.get(&tree, id).unwrap()
                );
            }
            // Query immediately, before later appends can materialize any
            // pending merge. This also exercises the live bagging caches.
            let cp = belt.checkpoint_at(size).unwrap();
            for index in [0, size / 2, size - 1] {
                verify_inclusion(
                    &cp,
                    index,
                    &records[index as usize],
                    &belt.prove_inclusion(index, size).unwrap(),
                )
                .unwrap();
            }
            let previous = belt.checkpoint_at(size - 1).unwrap();
            verify_consistency(
                &previous,
                &cp,
                &belt.prove_consistency(size - 1, size).unwrap(),
            )
            .unwrap();
        }
        let mut inclusions = Vec::new();
        let mut consistencies = Vec::new();
        for size in 0..=records.len() as u64 {
            let cp = belt.checkpoint_at(size).unwrap();
            assert_eq!(cp.root, expected[size as usize]);
            for index in 0..size {
                let proof = belt.prove_inclusion(index, size).unwrap();
                assert!(proof.siblings.len() <= 2 * (size - index).ilog2() as usize + 3);
                inclusions.push((cp, index, records[index as usize].clone(), proof));
            }
            for old in 0..=size {
                let proof = belt.prove_consistency(old, size).unwrap();
                consistencies.push((belt.checkpoint_at(old).unwrap(), cp, proof));
            }
        }
        assert!(belt.checkpoint_at(130).is_err());
        assert!(belt.prove_inclusion(129, 129).is_err());
        assert!(belt.prove_consistency(5, 4).is_err());
        assert!(belt.prove_consistency(0, 130).is_err());
        drop(belt);
        drop(records);
        for (cp, index, record, proof) in inclusions {
            verify_inclusion(&cp, index, &record, &proof).unwrap();
        }
        for (old, new, proof) in consistencies {
            verify_consistency(&old, &new, &proof).unwrap();
        }
    }

    #[test]
    fn malformed_shapes_and_conflicting_histories_are_rejected() {
        let mut honest = Belt::default();
        let mut fork = Belt::default();
        for i in 0..33u64 {
            honest.append(&i.to_be_bytes()).unwrap();
            fork.append(&(if i == 5 { 999u64 } else { i }).to_be_bytes())
                .unwrap();
        }
        let old = honest.checkpoint_at(20).unwrap();
        let new = honest.checkpoint_at(33).unwrap();
        let inclusion = honest.prove_inclusion(5, 33).unwrap();
        let proof = honest.prove_consistency(20, 33).unwrap();
        let roundtrip: ConsistencyProof =
            serde_json::from_str(&serde_json::to_string(&proof).unwrap()).unwrap();
        verify_consistency(&old, &new, &roundtrip).unwrap();
        assert!(verify_inclusion(&new, 5, b"wrong record", &inclusion).is_err());
        assert!(verify_inclusion(&new, u64::MAX, b"", &inclusion).is_err());
        for i in 0..inclusion.siblings.len() {
            let mut bad = inclusion.clone();
            bad.siblings[i][0] ^= 1;
            assert!(verify_inclusion(&new, 5, &5u64.to_be_bytes(), &bad).is_err());
        }
        for i in 0..proof.nodes.len() {
            let mut bad = proof.clone();
            bad.nodes[i][0] ^= 1;
            assert!(verify_consistency(&old, &new, &bad).is_err());
        }
        let mut bad = proof.clone();
        bad.nodes.push([0; 32]);
        assert!(verify_consistency(&old, &new, &bad).is_err());
        bad.nodes = proof.nodes[..proof.nodes.len() - 1].to_vec();
        assert!(verify_consistency(&old, &new, &bad).is_err());
        let mut bad_inclusion = inclusion.clone();
        bad_inclusion.siblings.push([0; 32]);
        assert!(verify_inclusion(&new, 5, &5u64.to_be_bytes(), &bad_inclusion).is_err());
        let fork_new = fork.checkpoint_at(33).unwrap();
        assert!(
            verify_consistency(&old, &fork_new, &fork.prove_consistency(20, 33).unwrap()).is_err()
        );
        assert!(verify_consistency(&old, &fork_new, &proof).is_err());
        assert!(verify_consistency(&new, &old, &proof).is_err());
        assert!(verify_consistency(&new, &fork_new, &ConsistencyProof::default()).is_err());
        let empty = honest.checkpoint_at(0).unwrap();
        assert!(verify_consistency(&empty, &new, &proof).is_err());
        assert!(verify_consistency(&new, &new, &proof).is_err());
        let bad_empty = Checkpoint {
            size: 0,
            root: [7; 32],
        };
        assert!(verify_consistency(&bad_empty, &new, &ConsistencyProof::default()).is_err());
        let oversized = Checkpoint {
            size: MAX_SIZE + 1,
            root: new.root,
        };
        assert!(verify_consistency(&empty, &oversized, &ConsistencyProof::default()).is_err());
        assert!(verify_inclusion(&oversized, 0, b"", &InclusionProof::default()).is_err());
    }

    #[test]
    fn large_endpoint_shapes_remain_small_without_allocating_the_log() {
        for new in [1 << 20, (1 << 40) - 1, 1 << 40, (1 << 40) + 1, MAX_SIZE] {
            for delta in [1, 2, 3, 17, 1024, new / 2] {
                let old = new - delta;
                if old == 0 {
                    continue;
                }
                let mut shapes = Shapes::default();
                let mut a = Topology::new(old, &mut shapes).unwrap();
                let mut b = Topology::new(new, &mut shapes).unwrap();
                let cut = shared_cut(&a, &mut b, old).unwrap();
                assert!(cut.len() <= 8 * delta.ilog2() as usize + 16);
                let labelled: Vec<_> = cut
                    .into_iter()
                    .map(|id| (b.nodes[id], hash::leaf(&b.nodes[id].start.to_be_bytes())))
                    .collect();
                let prefix = labelled.partition_point(|(node, _)| node.end <= old);
                let root = a.root;
                let mut consumed = 0;
                let old_root = close(&mut a, root, &labelled[..prefix], &mut consumed).unwrap();
                assert_eq!(consumed, prefix);
                let root = b.root;
                consumed = 0;
                let new_root = close(&mut b, root, &labelled, &mut consumed).unwrap();
                assert_eq!(consumed, labelled.len());
                // Synthetic cut hashes exercise the detached proof shape; they
                // are not evidence of actually storing this many records.
                verify_consistency(
                    &Checkpoint {
                        size: old,
                        root: old_root,
                    },
                    &Checkpoint {
                        size: new,
                        root: new_root,
                    },
                    &ConsistencyProof {
                        nodes: labelled.into_iter().map(|(_, h)| h).collect(),
                    },
                )
                .unwrap();
                assert!(a.nodes.len() < 1024 && b.nodes.len() < 1024);
            }
        }
    }
}
