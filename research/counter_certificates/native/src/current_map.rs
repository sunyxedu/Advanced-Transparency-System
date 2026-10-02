//! Ephemeral replay state for the exact persistent-map byte commitment.
use super::*;

#[derive(Clone, Copy, Debug)]
struct CurrentLeaf { key: Hash, value: HistoryValue, hash: Hash }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CurrentMapAppendWork {
    pub branch_reads: usize, pub key_bytes_scanned: usize, pub insertion_search_comparisons: usize,
    pub rehashed_branches: usize, pub new_leaves: usize, pub new_branches: usize, pub hashes: usize,
    pub storage: SegmentWork, pub temporary_path_capacity: usize,
}
impl CurrentMapAppendWork {
    pub(crate) fn include(&mut self, other: Self) {
        self.branch_reads += other.branch_reads; self.key_bytes_scanned += other.key_bytes_scanned;
        self.insertion_search_comparisons += other.insertion_search_comparisons; self.rehashed_branches += other.rehashed_branches;
        self.new_leaves += other.new_leaves; self.new_branches += other.new_branches; self.hashes += other.hashes;
        self.storage += other.storage; self.temporary_path_capacity = self.temporary_path_capacity.max(other.temporary_path_capacity);
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CurrentMapMemory { pub leaves: usize, pub branches: usize, pub leaf_nodes: usize, pub branch_nodes: usize }
impl CurrentMapMemory { pub fn heap_bytes(self) -> usize { self.leaves + self.branches } }

pub(crate) struct CurrentHistoryMap {
    context: Hash, current: Option<NodeRef>, checkpoint: Checkpoint,
    leaves: Segments<CurrentLeaf>, branches: Segments<Branch>, hashes: usize, failed: bool,
}
impl CurrentHistoryMap {
    pub fn new(context: Hash) -> Self {
        Self { context, current: None, checkpoint: empty_map_checkpoint(&context),
            leaves: Segments::default(), branches: Segments::default(), hashes: 2, failed: false }
    }
    pub fn checkpoint(&self) -> Result<Checkpoint, ArchiveError> {
        if self.failed { Err(ArchiveError::Failed) } else { Ok(self.checkpoint) }
    }
    pub fn hashes(&self) -> usize { self.hashes }
    pub fn memory(&self) -> CurrentMapMemory {
        CurrentMapMemory { leaves: self.leaves.heap_bytes(), branches: self.branches.heap_bytes(),
            leaf_nodes: self.leaves.len(), branch_nodes: self.branches.len() }
    }
    fn hash(&self, node: NodeRef) -> Hash {
        if node.leaf() { self.leaves[node.index()].hash } else { self.branches[node.index()].hash }
    }
    pub fn append(&mut self, event: Event) -> Result<CurrentMapAppendWork, ArchiveError> {
        if self.failed { return Err(ArchiveError::Failed); } self.failed = true;
        let count = self.checkpoint.count.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let mut path = Vec::new(); let mut terminal = self.current;
        while let Some(node) = terminal {
            if node.leaf() { break; }
            let branch = self.branches[node.index()]; path.push(node.index());
            terminal = Some(branch.children[direction(&event.key, branch.bit)]);
        }
        let mut work = CurrentMapAppendWork { branch_reads: path.len(), temporary_path_capacity: path.capacity(), ..Default::default() };
        let difference = terminal.and_then(|node| {
            let (bit, scanned) = differing_bit(&event.key, &self.leaves[node.index()].key);
            work.key_bytes_scanned = scanned; bit
        });
        let existing = terminal.filter(|_| difference.is_none());
        let (prior_count, prior_head) = match existing {
            Some(node) => { let value = self.leaves[node.index()].value; (value.count, value.head) }
            None => { work.new_leaves = 1; work.hashes += 1; (0, empty_chain(&self.context, &event.key)) }
        };
        let history_count = prior_count.checked_add(1).ok_or(ArchiveError::SizeOverflow)?;
        let last = Occurrence { position: count - 1, record: event.record };
        let value = HistoryValue { count: history_count, head: chain_step(&self.context, &event.key, prior_head, history_count, last), last };
        let leaf = CurrentLeaf { key: event.key, value, hash: leaf_hash(&self.context, &event.key, value) }; work.hashes += 2;
        let mut root = match existing {
            Some(node) => { self.leaves[node.index()] = leaf; node }
            None => { let node = NodeRef::new(self.leaves.len(), true)?; work.storage += self.leaves.push(leaf)?; node }
        };
        let changed = if let Some(bit) = difference {
            let cut = path.partition_point(|&i| { work.insertion_search_comparisons += 1; self.branches[i].bit < bit });
            let old = if cut < path.len() { NodeRef::new(path[cut], false)? } else { terminal.ok_or(ArchiveError::Invariant)? };
            let mut children = [old; 2]; children[direction(&event.key, bit)] = root;
            let hash = branch_hash(&self.context, bit, [self.hash(children[0]), self.hash(children[1])]);
            root = NodeRef::new(self.branches.len(), false)?;
            work.storage += self.branches.push(Branch { bit, children, hash })?;
            work.new_branches = 1; work.rehashed_branches += 1; work.hashes += 1; cut
        } else { path.len() };
        for &index in path[..changed].iter().rev() {
            let old = self.branches[index]; let mut children = old.children;
            children[direction(&event.key, old.bit)] = root;
            let hash = branch_hash(&self.context, old.bit, [self.hash(children[0]), self.hash(children[1])]);
            self.branches[index] = Branch { bit: old.bit, children, hash };
            root = NodeRef::new(index, false)?; work.rehashed_branches += 1; work.hashes += 1;
        }
        self.checkpoint = wrapped(&self.context, count, self.hash(root)); work.hashes += 1;
        self.current = Some(root); self.hashes += work.hashes; self.failed = false; Ok(work)
    }
}
