//! One explicit graph trial and resumable packed-cell authentication.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackedSetMode { Table, Root }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackedSetStage {
    Validate, ReserveRows, ZeroRows, ReserveEdges, HashEdges, ReserveQueue, Queue, Peel, CheckGraph,
    GraphReady, Cyclic, ZeroBlocks, Orient, ZeroNodes, Ranks, Leaf, Merge, Store, Finish, Complete, Failed,
}
impl PackedSetStage {
    fn graph(self) -> bool {
        matches!(self, Self::Validate | Self::ReserveRows | Self::ZeroRows | Self::ReserveEdges
            | Self::HashEdges | Self::ReserveQueue | Self::Queue | Self::Peel | Self::CheckGraph)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PackedSetWork {
    pub graph_steps: usize, pub encoding_steps: usize, pub allocations: usize,
    pub validated_keys: usize, pub graph_vertices: usize, pub key_hashes: usize,
    pub queue_pops: usize, pub peeled_edges: usize, pub oriented_keys: usize,
    pub zero_blocks: usize, pub zero_nodes: usize, pub rank_blocks: usize,
    pub leaf_hashes: usize, pub parent_hashes: usize, pub frontier_stores: usize,
    /// Includes transferred input capacity; excludes inline job/output headers,
    /// stack locals, allocator metadata, allocation/free latency and process RSS.
    pub input_capacity_bytes: usize, pub peak_graph_heap_bytes: usize, pub peak_heap_bytes: usize,
}
impl PackedSetWork {
    pub fn steps(self) -> usize { self.graph_steps + self.encoding_steps }
    pub fn hashes(self) -> usize { self.key_hashes + self.leaf_hashes + self.parent_hashes }
    pub fn hashed_bytes(self) -> u128 {
        self.key_hashes as u128 * (KEY_DOMAIN.len() + 64) as u128
            + self.leaf_hashes as u128 * (BLOCK_DOMAIN.len() + 48) as u128
            + self.parent_hashes as u128 * (NODE_DOMAIN.len() + 64) as u128
    }
    pub fn sha256_compressions(self) -> u128 {
        self.key_hashes as u128 * (KEY_DOMAIN.len() as u128 + 64 + 9).div_ceil(64)
            + self.leaf_hashes as u128 * (BLOCK_DOMAIN.len() as u128 + 48 + 9).div_ceil(64)
            + self.parent_hashes as u128 * (NODE_DOMAIN.len() as u128 + 64 + 9).div_ceil(64)
    }
}
#[derive(Debug)]
pub enum PackedSetProduct { Table(PackedSetTable), Root(PackedSetRoot) }
impl PackedSetProduct {
    pub fn root(&self) -> PackedSetRoot { match self { Self::Table(t) => t.root(), Self::Root(r) => *r } }
    fn heap_bytes(&self) -> usize { match self { Self::Table(t) => t.memory().heap_bytes, Self::Root(_) => 0 } }
}

/// Constructor and finalization do not scan input. A graph trial takes
/// 2d+2r+Q+4 steps. Encoding takes d+7B (table) or d+4B+1 (root) steps.
/// Each step performs constant native work and at most one index hash;
/// explicit reservations exclude allocator/free latency. No automatic retry.
#[derive(Debug)]
pub struct PackedSetJob {
    mode: PackedSetMode, stage: PackedSetStage, distinct: usize, geometry: Geometry, seed: Hash,
    keys: Vec<Hash>, degree: Vec<usize>, edge_xor: Vec<usize>, edges: Vec<[usize; 2]>,
    queue: Vec<usize>, order: Vec<(usize, usize)>, cursor: usize,
    blocks: Vec<Block>, nodes: Vec<Hash>, ranks: Vec<usize>, frontier: Vec<Hash>,
    pending: Option<Hash>, level: u32, merges: u32,
    result: Option<PackedSetProduct>, work: PackedSetWork,
}
impl PackedSetJob {
    pub fn new(keys: Vec<Hash>, seed: Hash, mode: PackedSetMode) -> Result<Self, PackedSetError> {
        let distinct = keys.len();
        if distinct == 0 { return Err(PackedSetError::Empty); }
        let g = geometry(distinct).ok_or(PackedSetError::SizeOverflow)?;
        for (count, width) in [(g.vertices, size_of::<usize>()), (distinct, size_of::<[usize; 2]>()),
            (g.blocks, size_of::<Block>()), (g.nodes, size_of::<Hash>()), (g.blocks + 1, size_of::<usize>())] {
            count.checked_mul(width).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(PackedSetError::SizeOverflow)?;
        }
        let input_capacity_bytes = keys.capacity() * size_of::<Hash>();
        Ok(Self { mode, stage: PackedSetStage::Validate, distinct, geometry: g, seed, keys,
            degree: Vec::new(), edge_xor: Vec::new(), edges: Vec::new(), queue: Vec::new(), order: Vec::new(), cursor: 0,
            blocks: Vec::new(), nodes: Vec::new(), ranks: Vec::new(), frontier: Vec::new(), pending: None,
            level: 0, merges: 0, result: None, work: PackedSetWork { input_capacity_bytes,
                peak_heap_bytes: input_capacity_bytes, peak_graph_heap_bytes: input_capacity_bytes, ..Default::default() } })
    }
    pub fn stage(&self) -> PackedSetStage { self.stage }
    pub(crate) fn seed(&self) -> Hash { self.seed }
    pub fn graph_ready(&self) -> bool { self.stage == PackedSetStage::GraphReady }
    pub fn is_cyclic(&self) -> bool { self.stage == PackedSetStage::Cyclic }
    pub fn complete(&self) -> bool { self.stage == PackedSetStage::Complete }
    pub fn work(&self) -> PackedSetWork { self.work }
    pub fn root(&self) -> Option<PackedSetRoot> { self.result.as_ref().map(PackedSetProduct::root) }
    pub fn heap_bytes(&self) -> usize {
        self.keys.capacity() * size_of::<Hash>()
            + (self.degree.capacity() + self.edge_xor.capacity() + self.queue.capacity() + self.ranks.capacity()) * size_of::<usize>()
            + self.edges.capacity() * size_of::<[usize; 2]>() + self.order.capacity() * size_of::<(usize, usize)>()
            + self.blocks.capacity() * size_of::<Block>() + (self.nodes.capacity() + self.frontier.capacity()) * size_of::<Hash>()
            + self.result.as_ref().map_or(0, PackedSetProduct::heap_bytes)
    }
    fn sample_heap(&mut self, graph: bool) {
        let bytes = self.heap_bytes(); self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(bytes);
        if graph { self.work.peak_graph_heap_bytes = self.work.peak_graph_heap_bytes.max(bytes); }
    }
    pub fn advance_graph(&mut self, budget: usize) -> Result<usize, PackedSetError> {
        if self.stage == PackedSetStage::Failed { return Err(PackedSetError::Failed); }
        if !self.stage.graph() && !self.graph_ready() && !self.is_cyclic() { return Err(PackedSetError::WrongPhase); }
        let mut used = 0;
        while used < budget && self.stage.graph() {
            self.work.graph_steps = self.work.graph_steps.checked_add(1).ok_or_else(|| {
                self.stage = PackedSetStage::Failed; PackedSetError::SizeOverflow
            })?;
            let result = self.graph_step(); self.sample_heap(true);
            if let Err(error) = result { self.stage = PackedSetStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    pub fn advance_encoding(&mut self, budget: usize) -> Result<usize, PackedSetError> {
        if self.stage == PackedSetStage::Failed { return Err(PackedSetError::Failed); }
        if self.stage.graph() || self.is_cyclic() { return Err(PackedSetError::WrongPhase); }
        let mut used = 0;
        while used < budget && !self.complete() {
            self.work.encoding_steps = self.work.encoding_steps.checked_add(1).ok_or_else(|| {
                self.stage = PackedSetStage::Failed; PackedSetError::SizeOverflow
            })?;
            let result = self.encoding_step(); self.sample_heap(false);
            if let Err(error) = result { self.stage = PackedSetStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    fn graph_step(&mut self) -> Result<(), PackedSetError> {
        use PackedSetStage as S;
        self.stage = match self.stage {
            S::Validate => {
                if self.cursor > 0 && self.keys[self.cursor - 1] >= self.keys[self.cursor] { return Err(PackedSetError::KeyOrder); }
                self.cursor += 1; self.work.validated_keys += 1;
                if self.cursor == self.distinct { self.cursor = 0; S::ReserveRows } else { S::Validate }
            }
            S::ReserveRows => {
                self.degree = reserved(self.geometry.vertices)?;
                self.edge_xor = reserved(self.geometry.vertices)?;
                self.work.allocations += 2; S::ZeroRows
            }
            S::ZeroRows => {
                self.degree.push(0); self.edge_xor.push(0); self.work.graph_vertices += 1;
                if self.degree.len() == self.geometry.vertices { S::ReserveEdges } else { S::ZeroRows }
            }
            S::ReserveEdges => { self.edges = reserved(self.distinct)?; self.work.allocations += 1; S::HashEdges }
            S::HashEdges => {
                let index = self.edges.len(); let ends = endpoints(&self.seed, &self.keys[index], self.geometry.part);
                for vertex in ends { self.degree[vertex] += 1; self.edge_xor[vertex] ^= index; }
                self.edges.push(ends); self.work.key_hashes += 1;
                if self.edges.len() == self.distinct { S::ReserveQueue } else { S::HashEdges }
            }
            S::ReserveQueue => {
                self.queue = reserved(self.geometry.vertices)?;
                self.order = reserved(self.distinct)?;
                self.work.allocations += 2; S::Queue
            }
            S::Queue => {
                if self.degree[self.cursor] == 1 { self.queue.push(self.cursor); }
                self.cursor += 1;
                if self.cursor == self.geometry.vertices { self.cursor = 0; if self.queue.is_empty() { S::CheckGraph } else { S::Peel } }
                else { S::Queue }
            }
            S::Peel => {
                let vertex = self.queue[self.cursor]; self.cursor += 1; self.work.queue_pops += 1;
                if self.degree[vertex] == 1 {
                    let edge = self.edge_xor[vertex]; self.order.push((edge, vertex)); self.work.peeled_edges += 1;
                    for at in self.edges[edge] {
                        self.degree[at] -= 1; self.edge_xor[at] ^= edge;
                        if self.degree[at] == 1 { assert!(self.queue.len() < self.geometry.vertices); self.queue.push(at); }
                    }
                }
                if self.cursor == self.queue.len() { S::CheckGraph } else { S::Peel }
            }
            S::CheckGraph => {
                self.degree = Vec::new(); self.edge_xor = Vec::new(); self.queue = Vec::new(); self.cursor = 0;
                if self.order.len() == self.distinct { S::GraphReady } else { S::Cyclic }
            }
            _ => unreachable!("graph service state"),
        };
        Ok(())
    }
    fn encoding_step(&mut self) -> Result<(), PackedSetError> {
        use PackedSetStage as S;
        self.stage = match self.stage {
            S::GraphReady => {
                self.keys = Vec::new();
                self.blocks = reserved(self.geometry.blocks)?;
                self.frontier = reserved(self.geometry.blocks.trailing_zeros() as usize + 1)?;
                self.work.allocations += 2;
                if self.mode == PackedSetMode::Table {
                    self.nodes = reserved(self.geometry.nodes)?;
                    self.ranks = reserved(self.geometry.blocks + 1)?;
                    self.ranks.push(0); self.work.allocations += 2;
                }
                S::ZeroBlocks
            }
            S::ZeroBlocks => {
                self.blocks.push([0; 4]); self.work.zero_blocks += 1;
                if self.blocks.len() == self.geometry.blocks { S::Orient } else { S::ZeroBlocks }
            }
            S::Orient => {
                let (edge, pivot) = self.order[self.distinct - 1 - self.cursor];
                if cell(&self.blocks, pivot) & 2 != 0 { return Err(PackedSetError::Invariant); }
                let side = usize::from(pivot >= self.geometry.part);
                let other = self.edges[edge][1 - side];
                let value = ((side as u8) ^ (cell(&self.blocks, other) & 1)) | 2;
                set_cell(&mut self.blocks, pivot, value);
                self.cursor += 1; self.work.oriented_keys += 1;
                if self.cursor == self.distinct {
                    self.edges = Vec::new(); self.order = Vec::new(); self.cursor = 0;
                    if self.mode == PackedSetMode::Table { S::ZeroNodes } else { S::Leaf }
                } else { S::Orient }
            }
            S::ZeroNodes => {
                self.nodes.push([0; 32]); self.work.zero_nodes += 1;
                if self.nodes.len() == self.geometry.nodes { S::Ranks } else { S::ZeroNodes }
            }
            S::Ranks => {
                let count: usize = self.blocks[self.cursor].iter().map(|word| (word & OCCUPANCY).count_ones() as usize).sum();
                self.ranks.push(self.ranks.last().copied().unwrap() + count);
                self.cursor += 1; self.work.rank_blocks += 1;
                if self.cursor == self.geometry.blocks {
                    if self.ranks.last().copied() != Some(self.distinct) { return Err(PackedSetError::Invariant); }
                    self.cursor = 0; S::Leaf
                } else { S::Ranks }
            }
            S::Leaf => {
                let hash = block_hash(self.geometry.vertices, self.cursor, &self.blocks[self.cursor]);
                if self.mode == PackedSetMode::Table { self.nodes[self.geometry.blocks - 1 + self.cursor] = hash; }
                self.pending = Some(hash); self.level = 0; self.merges = self.cursor.trailing_ones(); self.work.leaf_hashes += 1;
                if self.merges == 0 { S::Store } else { S::Merge }
            }
            S::Merge => {
                let left = self.frontier.pop().ok_or(PackedSetError::Invariant)?;
                let right = self.pending.ok_or(PackedSetError::Invariant)?;
                let hash = parent_hash(&left, &right);
                self.level += 1; self.merges -= 1; self.work.parent_hashes += 1;
                if self.mode == PackedSetMode::Table { self.nodes[((self.geometry.blocks + self.cursor) >> self.level) - 1] = hash; }
                self.pending = Some(hash);
                if self.merges == 0 { S::Store } else { S::Merge }
            }
            S::Store => {
                self.frontier.push(self.pending.take().ok_or(PackedSetError::Invariant)?);
                self.cursor += 1; self.work.frontier_stores += 1;
                if self.cursor == self.geometry.blocks { S::Finish } else { S::Leaf }
            }
            S::Finish => {
                if self.frontier.len() != 1 { return Err(PackedSetError::Invariant); }
                let root = PackedSetRoot { distinct: self.distinct, seed: self.seed, hash: self.frontier[0] };
                self.result = Some(match self.mode {
                    PackedSetMode::Table => {
                        if self.nodes.first().copied() != Some(root.hash) { return Err(PackedSetError::Invariant); }
                        PackedSetProduct::Table(PackedSetTable { distinct: self.distinct, seed: self.seed,
                            blocks: std::mem::take(&mut self.blocks), nodes: std::mem::take(&mut self.nodes), ranks: std::mem::take(&mut self.ranks) })
                    }
                    PackedSetMode::Root => { self.blocks = Vec::new(); PackedSetProduct::Root(root) }
                });
                self.frontier = Vec::new(); S::Complete
            }
            S::Complete => unreachable!("complete job is not stepped"),
            _ => return Err(PackedSetError::WrongPhase),
        };
        Ok(())
    }
    pub fn retry_keys(self) -> Result<Vec<Hash>, PackedSetError> {
        if self.is_cyclic() { Ok(self.keys) } else { Err(PackedSetError::WrongPhase) }
    }
    pub fn finish(self) -> Result<PackedSetProduct, PackedSetError> {
        match self.stage {
            PackedSetStage::Complete => Ok(self.result.expect("completed packed set")),
            PackedSetStage::Failed => Err(PackedSetError::Failed),
            _ => Err(PackedSetError::Incomplete),
        }
    }
}
