//! One explicitly seeded trial with separate graph and encoding service phases.
use super::*;
use ats_grouped_catalog_research::SelectBuilder;
use crate::{WideCounterBuilder, WideCounterRootBuilder};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectSlotMode { Table, Root }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PerfectSlotStage {
    Validate, ReserveRows, ZeroRows, ReserveEdges, HashEdges, ReserveQueue, Queue, Peel, CheckGraph,
    GraphReady, Cyclic, ZeroValues, Orient, ReserveHelpers, ZeroHelper, ScanVertices, StartPivots, Pivots,
    StartOrientation, Orientation, StartCounters, Counters, Finish, Complete, Failed,
}
impl PerfectSlotStage {
    fn graph(self) -> bool {
        matches!(self, Self::Validate | Self::ReserveRows | Self::ZeroRows | Self::ReserveEdges
            | Self::HashEdges | Self::ReserveQueue | Self::Queue | Self::Peel | Self::CheckGraph)
    }
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PerfectSlotJobWork {
    pub graph_steps: usize, pub encoding_steps: usize, pub allocations: usize,
    pub validated_keys: usize, pub zeroed_graph_vertices: usize, pub zeroed_value_vertices: usize,
    pub helper_words: usize, pub helper_vertices: usize, pub counter_steps: usize,
    pub build: PerfectSlotBuildWork,
    /// Includes owned input capacity, including excess reserved by the caller.
    /// Excludes the inline job/header, stack locals, allocator metadata and RSS.
    pub input_capacity_bytes: usize, pub peak_graph_heap_bytes: usize, pub peak_heap_bytes: usize,
}
impl PerfectSlotJobWork {
    pub fn steps(self) -> usize { self.graph_steps + self.encoding_steps }
    pub fn hashes(self) -> usize { self.build.hashes() }
    pub fn hashed_bytes(self) -> u128 { self.build.hashed_bytes() }
    pub fn sha256_compressions(self) -> u128 { self.build.sha256_compressions() }
}
#[derive(Debug)]
pub enum PerfectSlotProduct { Table(PerfectSlotTable), Root(PerfectSlotRoot) }
impl PerfectSlotProduct {
    pub fn root(&self) -> PerfectSlotRoot { match self { Self::Table(t) => t.root(), Self::Root(r) => *r } }
    fn heap_bytes(&self) -> usize { match self { Self::Table(t) => t.memory().heap_bytes, Self::Root(_) => 0 } }
}
#[derive(Debug)]
enum CounterJob { Table(WideCounterBuilder), Root(WideCounterRootBuilder) }
impl CounterJob {
    fn new(mode: PerfectSlotMode, values: Vec<usize>, total: usize) -> Result<Self, PerfectSlotError> {
        Ok(match mode {
            PerfectSlotMode::Table => Self::Table(WideCounterBuilder::new(values, total, 256).map_err(PerfectSlotError::CounterBuild)?),
            PerfectSlotMode::Root => Self::Root(WideCounterRootBuilder::new(values, total, 256).map_err(PerfectSlotError::CounterBuild)?),
        })
    }
    fn advance(&mut self) -> Result<usize, PerfectSlotError> {
        match self { Self::Table(b) => b.advance(1), Self::Root(b) => b.advance(1) }.map_err(PerfectSlotError::CounterBuild)
    }
    fn complete(&self) -> bool { match self { Self::Table(b) => b.complete(), Self::Root(b) => b.complete() } }
    fn work(&self) -> (usize, usize, WideBuildWork) {
        match self {
            Self::Table(b) => { let w = b.work(); (w.steps, w.allocations, w.encoding) }
            Self::Root(b) => { let w = b.work(); (w.steps, w.allocations, w.encoding) }
        }
    }
    fn heap_bytes(&self) -> usize { match self { Self::Table(b) => b.heap_bytes(), Self::Root(b) => b.heap_bytes() } }
    fn finish(self) -> Result<CounterProduct, PerfectSlotError> {
        Ok(match self {
            Self::Table(b) => CounterProduct::Table(b.finish().map_err(PerfectSlotError::CounterBuild)?),
            Self::Root(b) => CounterProduct::Root(b.finish().map_err(PerfectSlotError::CounterBuild)?),
        })
    }
}
#[derive(Debug)]
enum CounterProduct { Table(WideCounterTree), Root(WideCounterRoot) }
impl CounterProduct {
    fn heap_bytes(&self) -> usize { match self { Self::Table(t) => t.heap_bytes(), Self::Root(_) => 0 } }
}

/// Constructor and finishing moves do not scan input. Each service step does a
/// fixed number of native-word operations and at most one index hash. Explicit
/// reservations exclude allocator/free latency. Input preparation is external.
/// For d keys, r vertices and Q queue pops, graph service takes 2d+2r+Q+4 steps.
/// No retry, randomness, interval scheduler or semantic certification is supplied.
#[derive(Debug)]
pub struct PerfectSlotJob {
    mode: PerfectSlotMode, stage: PerfectSlotStage, distinct: usize, part: usize, vertices: usize,
    seed: Hash, total: usize, orientation_total: usize, cursor: usize,
    entries: Vec<(Hash, usize)>, degree: Vec<usize>, edge_xor: Vec<usize>, edges: Vec<[usize; 2]>,
    queue: Vec<usize>, order: Vec<(usize, usize)>, values: Vec<usize>, counts: Vec<usize>,
    helper: Vec<u64>, positions: Vec<usize>, select: Option<SelectBuilder>, pivots: Option<SelectIndex>,
    counter: Option<CounterJob>, orientation: Option<CounterProduct>, counters: Option<CounterProduct>,
    result: Option<PerfectSlotProduct>, work: PerfectSlotJobWork,
}
impl PerfectSlotJob {
    pub fn new(entries: Vec<(Hash, usize)>, seed: Hash, mode: PerfectSlotMode) -> Result<Self, PerfectSlotError> {
        let distinct = entries.len(); if distinct == 0 { return Err(PerfectSlotError::Empty); }
        let part = part_size(distinct).ok_or(PerfectSlotError::SizeOverflow)?;
        let vertices = part.checked_mul(2).ok_or(PerfectSlotError::SizeOverflow)?;
        for (count, width) in [(vertices, size_of::<usize>()), (distinct, size_of::<[usize; 2]>())] {
            count.checked_mul(width).filter(|&n| n <= isize::MAX as usize).ok_or(PerfectSlotError::SizeOverflow)?;
        }
        let input_capacity_bytes = entries.capacity() * size_of::<(Hash, usize)>();
        let work = PerfectSlotJobWork { input_capacity_bytes, peak_graph_heap_bytes: input_capacity_bytes,
            peak_heap_bytes: input_capacity_bytes, build: PerfectSlotBuildWork { graph_vertices: vertices, ..Default::default() },
            ..Default::default() };
        Ok(Self { mode, stage: PerfectSlotStage::Validate, distinct, part, vertices, seed, total: 0,
            orientation_total: 0, cursor: 0, entries, degree: Vec::new(), edge_xor: Vec::new(), edges: Vec::new(),
            queue: Vec::new(), order: Vec::new(), values: Vec::new(), counts: Vec::new(), helper: Vec::new(), positions: Vec::new(),
            select: None, pivots: None, counter: None, orientation: None, counters: None, result: None, work })
    }
    pub fn stage(&self) -> PerfectSlotStage { self.stage }
    pub fn graph_ready(&self) -> bool { self.stage == PerfectSlotStage::GraphReady }
    pub fn is_cyclic(&self) -> bool { self.stage == PerfectSlotStage::Cyclic }
    pub fn complete(&self) -> bool { self.stage == PerfectSlotStage::Complete }
    pub fn root(&self) -> Option<PerfectSlotRoot> { self.result.as_ref().map(PerfectSlotProduct::root) }
    pub fn work(&self) -> PerfectSlotJobWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<(Hash, usize)>()
            + (self.degree.capacity() + self.edge_xor.capacity() + self.queue.capacity() + self.values.capacity()
                + self.counts.capacity() + self.positions.capacity()) * size_of::<usize>()
            + self.edges.capacity() * size_of::<[usize; 2]>() + self.order.capacity() * size_of::<(usize, usize)>()
            + self.helper.capacity() * size_of::<u64>()
            + self.select.as_ref().map_or(0, SelectBuilder::allocated_heap_bytes)
            + self.pivots.as_ref().map_or(0, SelectIndex::allocated_heap_bytes)
            + self.counter.as_ref().map_or(0, CounterJob::heap_bytes)
            + self.orientation.as_ref().map_or(0, CounterProduct::heap_bytes)
            + self.counters.as_ref().map_or(0, CounterProduct::heap_bytes)
            + self.result.as_ref().map_or(0, PerfectSlotProduct::heap_bytes)
    }
    fn sample_heap(&mut self, graph: bool) {
        let bytes = self.heap_bytes(); self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(bytes);
        if graph { self.work.peak_graph_heap_bytes = self.work.peak_graph_heap_bytes.max(bytes); }
    }
    /// Stops at GraphReady, before allocating or constructing orientation data.
    /// Cyclic is terminal for this seed; the caller chooses whether to retry.
    pub fn advance_graph(&mut self, budget: usize) -> Result<usize, PerfectSlotError> {
        if self.stage == PerfectSlotStage::Failed { return Err(PerfectSlotError::Failed); }
        if !self.stage.graph() && !self.graph_ready() && !self.is_cyclic() { return Err(PerfectSlotError::WrongPhase); }
        let mut used = 0;
        while used < budget && self.stage.graph() {
            used += 1; self.work.graph_steps += 1;
            let result = self.graph_step(); self.sample_heap(true);
            if let Err(error) = result { self.stage = PerfectSlotStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    pub fn advance_encoding(&mut self, budget: usize) -> Result<usize, PerfectSlotError> {
        if self.stage == PerfectSlotStage::Failed { return Err(PerfectSlotError::Failed); }
        if self.stage.graph() || self.is_cyclic() { return Err(PerfectSlotError::WrongPhase); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.encoding_steps += 1;
            let result = self.encoding_step(); self.sample_heap(false);
            if let Err(error) = result { self.stage = PerfectSlotStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn graph_step(&mut self) -> Result<(), PerfectSlotError> {
        use PerfectSlotStage as S;
        self.stage = match self.stage {
            S::Validate => {
                let (key, count) = self.entries[self.cursor];
                if self.cursor > 0 && self.entries[self.cursor - 1].0 >= key { return Err(PerfectSlotError::KeyOrder); }
                if count == 0 { return Err(PerfectSlotError::ZeroCount); }
                self.total = self.total.checked_add(count).ok_or(PerfectSlotError::SizeOverflow)?;
                self.cursor += 1; self.work.validated_keys += 1;
                if self.cursor == self.distinct {
                    self.total.checked_add(self.vertices).and_then(|n| n.checked_add(1)).ok_or(PerfectSlotError::SizeOverflow)?;
                    self.vertices.checked_mul(2).and_then(|n| n.checked_add(1)).ok_or(PerfectSlotError::SizeOverflow)?;
                    self.cursor = 0; S::ReserveRows
                } else { S::Validate }
            }
            S::ReserveRows => {
                self.degree = reserved(self.vertices)?; self.work.allocations += 1;
                self.edge_xor = reserved(self.vertices)?; self.work.allocations += 1; S::ZeroRows
            }
            S::ZeroRows => {
                self.degree.push(0); self.edge_xor.push(0); self.work.zeroed_graph_vertices += 1;
                if self.degree.len() == self.vertices { S::ReserveEdges } else { S::ZeroRows }
            }
            S::ReserveEdges => { self.edges = reserved(self.distinct)?; self.work.allocations += 1; S::HashEdges }
            S::HashEdges => {
                let index = self.edges.len(); let ends = endpoints(&self.seed, &self.entries[index].0, self.part);
                for v in ends { self.degree[v] += 1; self.edge_xor[v] ^= index; }
                self.edges.push(ends); self.work.build.key_hashes += 1;
                if self.edges.len() == self.distinct { S::ReserveQueue } else { S::HashEdges }
            }
            S::ReserveQueue => {
                self.queue = reserved(self.vertices)?; self.work.allocations += 1;
                self.order = reserved(self.distinct)?; self.work.allocations += 1; S::Queue
            }
            S::Queue => {
                if self.degree[self.cursor] == 1 { self.queue.push(self.cursor); }
                self.cursor += 1;
                if self.cursor == self.vertices {
                    self.cursor = 0; if self.queue.is_empty() { S::CheckGraph } else { S::Peel }
                } else { S::Queue }
            }
            S::Peel => {
                let v = self.queue[self.cursor]; self.cursor += 1; self.work.build.queue_pops += 1;
                if self.degree[v] == 1 {
                    let edge = self.edge_xor[v]; self.order.push((edge, v)); self.work.build.peeled_edges += 1;
                    for u in self.edges[edge] {
                        self.degree[u] -= 1; self.edge_xor[u] ^= edge;
                        if self.degree[u] == 1 { assert!(self.queue.len() < self.vertices); self.queue.push(u); }
                    }
                }
                if self.cursor == self.queue.len() { S::CheckGraph } else { S::Peel }
            }
            S::CheckGraph => {
                self.degree = Vec::new(); self.edge_xor = Vec::new(); self.queue = Vec::new(); self.cursor = 0;
                if self.order.len() == self.distinct { S::GraphReady } else { S::Cyclic }
            }
            _ => unreachable!("graph service phase"),
        };
        Ok(())
    }
    fn encoding_step(&mut self) -> Result<(), PerfectSlotError> {
        use PerfectSlotStage as S;
        self.stage = match self.stage {
            S::GraphReady => {
                self.values = reserved(self.vertices)?; self.work.allocations += 1;
                self.counts = reserved(self.vertices)?; self.work.allocations += 1; S::ZeroValues
            }
            S::ZeroValues => {
                self.values.push(0); self.counts.push(0); self.work.zeroed_value_vertices += 1;
                if self.values.len() == self.vertices { S::Orient } else { S::ZeroValues }
            }
            S::Orient => {
                let (edge, pivot) = self.order[self.distinct - 1 - self.cursor];
                if self.counts[pivot] != 0 { return Err(PerfectSlotError::Invariant); }
                let side = usize::from(pivot >= self.part); let other = self.edges[edge][1 - side];
                self.values[pivot] = side ^ self.values[other]; self.orientation_total += self.values[pivot];
                self.counts[pivot] = self.entries[edge].1; self.cursor += 1; self.work.build.orientation_assignments += 1;
                if self.cursor == self.distinct {
                    self.entries = Vec::new(); self.edges = Vec::new(); self.order = Vec::new(); self.cursor = 0;
                    if self.mode == PerfectSlotMode::Table { S::ReserveHelpers } else { S::StartOrientation }
                } else { S::Orient }
            }
            S::ReserveHelpers => {
                self.helper = reserved(self.vertices.div_ceil(64))?; self.work.allocations += 1;
                self.positions = reserved(self.distinct)?; self.work.allocations += 1; S::ZeroHelper
            }
            S::ZeroHelper => {
                self.helper.push(0); self.work.helper_words += 1;
                if self.helper.len() == self.vertices.div_ceil(64) { S::ScanVertices } else { S::ZeroHelper }
            }
            S::ScanVertices => {
                self.helper[self.cursor / 64] |= (self.values[self.cursor] as u64) << (self.cursor % 64);
                if self.counts[self.cursor] > 0 { self.positions.push(self.cursor); }
                self.cursor += 1; self.work.helper_vertices += 1;
                if self.cursor == self.vertices { S::StartPivots } else { S::ScanVertices }
            }
            S::StartPivots => {
                if self.positions.len() != self.distinct { return Err(PerfectSlotError::Invariant); }
                self.select = Some(SelectBuilder::new(self.vertices, std::mem::take(&mut self.positions)).map_err(PerfectSlotError::Select)?); S::Pivots
            }
            S::Pivots => {
                let builder = self.select.as_mut().ok_or(PerfectSlotError::Invariant)?;
                let before = builder.work().allocations;
                let result = builder.advance(1);
                self.work.build.pivots = builder.work(); self.work.allocations += builder.work().allocations - before;
                if result.map_err(PerfectSlotError::Select)? != 1 { return Err(PerfectSlotError::Invariant); }
                // Completion allocates the directory box while input positions
                // still exist. Sample before finish drops that owned input.
                self.sample_heap(false);
                if self.select.as_ref().unwrap().is_complete() {
                    self.pivots = Some(self.select.take().unwrap().finish().map_err(PerfectSlotError::Select)?); S::StartOrientation
                } else { S::Pivots }
            }
            S::StartOrientation => {
                self.counter = Some(CounterJob::new(self.mode, std::mem::take(&mut self.values), self.orientation_total)?); S::Orientation
            }
            S::StartCounters => {
                self.counter = Some(CounterJob::new(self.mode, std::mem::take(&mut self.counts), self.total)?); S::Counters
            }
            S::Orientation | S::Counters => {
                let builder = self.counter.as_mut().ok_or(PerfectSlotError::Invariant)?; let before = builder.work();
                let result = builder.advance();
                let after = builder.work(); self.work.counter_steps += after.0 - before.0; self.work.allocations += after.1 - before.1;
                if self.stage == S::Orientation { self.work.build.orientation = after.2; } else { self.work.build.counters = after.2; }
                if result? != 1 { return Err(PerfectSlotError::Invariant); }
                self.sample_heap(false);
                if self.counter.as_ref().unwrap().complete() {
                    let product = self.counter.take().unwrap().finish()?;
                    if self.stage == S::Orientation { self.orientation = Some(product); S::StartCounters }
                    else { self.counters = Some(product); S::Finish }
                } else { self.stage }
            }
            S::Finish => {
                let orientation = self.orientation.take().ok_or(PerfectSlotError::Invariant)?;
                let counters = self.counters.take().ok_or(PerfectSlotError::Invariant)?;
                self.result = Some(match (self.mode, orientation, counters) {
                    (PerfectSlotMode::Root, CounterProduct::Root(orientation), CounterProduct::Root(counters)) =>
                        PerfectSlotProduct::Root(PerfectSlotRoot { distinct: self.distinct, seed: self.seed, orientation, counters }),
                    (PerfectSlotMode::Table, CounterProduct::Table(orientation), CounterProduct::Table(counters)) =>
                        PerfectSlotProduct::Table(PerfectSlotTable { distinct: self.distinct, seed: self.seed, orientation, counters,
                            helper_orientation: std::mem::take(&mut self.helper), pivots: self.pivots.take().ok_or(PerfectSlotError::Invariant)? }),
                    _ => return Err(PerfectSlotError::Invariant),
                }); S::Complete
            }
            _ => unreachable!("encoding service phase"),
        };
        Ok(())
    }
    /// Recover the same allocation after a cyclic graph. No data is cloned.
    pub fn into_retry_input(self) -> Result<Vec<(Hash, usize)>, PerfectSlotError> {
        if self.stage == PerfectSlotStage::Failed { return Err(PerfectSlotError::Failed); }
        if !self.is_cyclic() { return Err(PerfectSlotError::WrongPhase); } Ok(self.entries)
    }
    pub fn finish(self) -> Result<PerfectSlotProduct, PerfectSlotError> {
        if self.stage == PerfectSlotStage::Failed { return Err(PerfectSlotError::Failed); }
        self.result.ok_or(PerfectSlotError::Incomplete)
    }
}

#[cfg(test)]
#[path = "perfect_slot_job_tests.rs"]
mod tests;
