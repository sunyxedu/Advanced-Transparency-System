use crate::{Archive, CAPACITY, Mode, Profile, Program, Result, program::Stack, require};
use std::sync::Arc;

#[derive(Clone, Copy)]
struct Peak {
    hash: usize,
    height: usize,
    prev: Option<usize>,
    range: usize,
    run: usize,
}
struct Range { index: usize, stack: Stack }
struct Arena<T> { slots: Vec<Option<T>>, free: Vec<usize> }
impl<T> Default for Arena<T> {
    fn default() -> Self { Self { slots: Vec::new(), free: Vec::new() } }
}
impl<T> Arena<T> {
    fn insert(&mut self, value: T) -> usize {
        if let Some(i) = self.free.pop() { self.slots[i] = Some(value); i }
        else { self.slots.push(Some(value)); self.slots.len()-1 }
    }
    fn get(&self, i: usize) -> &T { self.slots[i].as_ref().expect("live arena slot") }
    fn get_mut(&mut self, i: usize) -> &mut T { self.slots[i].as_mut().expect("live arena slot") }
    fn remove(&mut self, i: usize) -> T {
        let value = self.slots[i].take().expect("live arena slot");
        self.free.push(i); value
    }
    fn allocated_bytes(&self) -> usize {
        self.slots.capacity()*size_of::<Option<T>>() + self.free.capacity()*size_of::<usize>()
    }
}

/// A persistent archive with mixed-radix delayed mountain merges. The short
/// bagging program is shared immutable setup, and is included in reporting.
pub struct Belt {
    log: Archive,
    program: Arc<Program>,
    outer_program: Arc<Program>,
    profile: Profile,
    peaks: Arena<Peak>,
    ranges: Arena<Range>,
    range_order: Vec<usize>,
    height_tails: [Option<usize>; 64],
    head: Option<usize>,
    upper: Stack,
    max_hashes: u64,
    max_blocks: u64,
    stack_ops: u64,
    max_stack_ops: u64,
}

impl Belt {
    pub fn new(context: [u8; 32], radix: usize, levels: usize, mode: Mode) -> Self {
        let program = Arc::new(match mode {
            Mode::Flat => Program::flat(128),
            Mode::Nested8 => Program::with_flat_prefix(128,8),
            _ => Program::new(128),
        });
        let outer_program = if mode == Mode::Buffered { Arc::new(Program::buffered(128)) } else { program.clone() };
        Self {
            log: Archive::new(context,radix,levels,mode), program, outer_program, profile: Profile::new(radix,levels),
            peaks: Arena::default(), ranges: Arena::default(), range_order: Vec::new(),
            height_tails: [None; 64], head: None, upper: Stack::default(),
            max_hashes: 0, max_blocks: 0, stack_ops: 0, max_stack_ops: 0,
        }
    }
    pub fn archive(&self) -> &Archive { &self.log }
    pub fn into_archive(self) -> Archive { self.log }
    pub fn program_max_joins(&self) -> [usize; 2] { [self.program.max_joins(),self.outer_program.max_joins()] }
    pub fn program_allocated_bytes(&self) -> usize {
        self.program.allocated_bytes() + if Arc::ptr_eq(&self.program,&self.outer_program) { 0 } else { self.outer_program.allocated_bytes() }
    }
    pub fn max_append_hashes(&self) -> u64 { self.max_hashes }
    pub fn max_append_blocks(&self) -> u64 { self.max_blocks }
    pub fn max_stack_ops(&self) -> u64 { self.max_stack_ops }
    pub fn stack_ops(&self) -> u64 { self.stack_ops }
    pub fn manager_allocated_bytes(&self) -> usize {
        size_of::<Self>() + self.profile.allocated_bytes() + self.peaks.allocated_bytes()
            + self.ranges.allocated_bytes() + self.range_order.capacity()*size_of::<usize>()
            + self.upper.allocated_bytes()
            + self.ranges.slots.iter().flatten().map(|r| r.stack.allocated_bytes()).sum::<usize>()
    }
    pub fn allocated_bytes(&self) -> usize {
        self.log.allocated_bytes() + self.manager_allocated_bytes() + self.program_allocated_bytes()
    }
    fn split_after(&self, left: usize, height: usize) -> bool {
        let peak = self.peaks.get(left);
        assert!(peak.height >= height && peak.height-height <= 2);
        peak.height-height == 2 || peak.run == self.profile.arity(peak.height+1)
    }
    fn local_append(&mut self, range: usize, hash: usize) {
        self.ranges.get_mut(range).stack.append(&self.program, &mut self.log, hash);
        self.stack_ops += 1;
    }
    fn local_pop(&mut self, range: usize, count: usize) {
        let stack = &mut self.ranges.get_mut(range).stack;
        stack.truncate(stack.len()-count);
        self.stack_ops += count as u64;
    }

    pub fn append(&mut self, record: &[u8]) -> Result<()> {
        let size = self.log.len().checked_add(1).filter(|&n| n <= CAPACITY).ok_or("size limit")?;
        let before_hashes = self.log.internal_hashes();
        let before_blocks = self.log.internal_blocks();
        let before_ops = self.stack_ops;
        let old_range_count = self.range_order.len();
        let due = self.profile.event(size);
        let leaf_hash = self.log.leaf(record);
        let run = self.head.filter(|&p| self.peaks.get(p).height == 0)
            .map_or(1, |p| self.peaks.get(p).run+1);
        let leaf = self.peaks.insert(Peak {
            hash: leaf_hash, height: 0, prev: self.head, range: usize::MAX, run,
        });
        let leaf_range = match self.head {
            Some(prev) if !self.split_after(prev, 0) => self.peaks.get(prev).range,
            _ => {
                let range = self.ranges.insert(Range { index: self.range_order.len(), stack: Stack::default() });
                self.range_order.push(range); range
            }
        };
        self.peaks.get_mut(leaf).range = leaf_range;
        let mut first_changed = self.ranges.get(leaf_range).index;
        self.head = Some(leaf);
        self.height_tails[0] = Some(leaf);

        let mut merged = None;
        if let Some(height) = due {
            let right = self.height_tails[height-1].expect("scheduled children exist");
            merged = Some(right);
            let old = *self.peaks.get(right);
            let arity = self.profile.arity(height);
            let mut hashes = [0; 4];
            let mut previous = Some(right);
            for i in (0..arity).rev() {
                let id = previous.expect("complete scheduled run");
                let peak = *self.peaks.get(id);
                assert_eq!(peak.height, height-1);
                assert_eq!(peak.range, old.range);
                hashes[i] = peak.hash;
                previous = peak.prev;
                if id != right { self.peaks.remove(id); }
            }
            let hash = self.log.join(&hashes[..arity]);
            let run = previous.filter(|&p| self.peaks.get(p).height == height)
                .map_or(1, |p| self.peaks.get(p).run+1);
            assert!(run <= self.profile.arity(height+1));
            {
                let peak = self.peaks.get_mut(right);
                peak.hash = hash; peak.height = height; peak.prev = previous; peak.run = run;
            }
            self.height_tails[height-1] = None;
            self.height_tails[height] = Some(right);
            first_changed = first_changed.min(self.ranges.get(old.range).index);
            let moved = previous.filter(|&prev| {
                self.peaks.get(prev).range != old.range && !self.split_after(prev, height)
            });
            if let Some(prev) = moved {
                let left_range = self.peaks.get(prev).range;
                let expected = if right == leaf { arity-1 } else { arity };
                assert_eq!(self.ranges.get(old.range).stack.len(), expected);
                let position = self.ranges.get(old.range).index;
                assert!(self.range_order.len()-position <= 2);
                self.range_order.remove(position);
                if let Some(&last) = self.range_order.get(position) {
                    self.ranges.get_mut(last).index = position;
                }
                self.ranges.remove(old.range);
                self.peaks.get_mut(right).range = left_range;
                first_changed = first_changed.min(self.ranges.get(left_range).index);
                self.local_append(left_range, hash);
            } else {
                self.local_pop(old.range, if right == leaf { arity-1 } else { arity });
                self.local_append(old.range, hash);
            }
        }
        if merged != Some(leaf) { self.local_append(leaf_range, leaf_hash); }
        require(first_changed <= old_range_count, "changed range prefix")?;
        let removed = old_range_count-first_changed;
        let added = self.range_order.len()-first_changed;
        assert!(removed <= 3 && added <= 3);
        self.upper.truncate(first_changed);
        self.stack_ops += removed as u64;
        for index in first_changed..self.range_order.len() {
            let range = self.range_order[index];
            let hash = self.ranges.get(range).stack.root(&self.program);
            self.upper.append(&self.outer_program, &mut self.log, hash);
            self.stack_ops += 1;
        }
        self.log.publish(self.upper.root(&self.outer_program),size);
        let hashes = self.log.internal_hashes()-before_hashes;
        let ops = self.stack_ops-before_ops;
        self.max_hashes = self.max_hashes.max(hashes);
        self.max_blocks = self.max_blocks.max(self.log.internal_blocks()-before_blocks);
        self.max_stack_ops = self.max_stack_ops.max(ops);
        // At most two local appends and three outer appends, plus a bottom join.
        assert!(hashes <= 1+2*self.program.max_joins() as u64+3*self.outer_program.max_joins() as u64);
        assert!(ops <= self.profile.radix() as u64+9);
        Ok(())
    }
}
