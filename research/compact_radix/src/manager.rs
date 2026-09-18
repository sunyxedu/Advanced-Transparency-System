use crate::{CompactArchive, Summary, CAPACITY, Program, Result, calendar::Calendar, program::Stack, require};
use std::sync::Arc;

#[derive(Clone, Copy)]
struct Peak {
    hash: Summary,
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

/// A mountain-only archive with fixed-radix delayed merges. The short
/// bagging program is shared immutable setup, and is included in reporting.
pub struct Belt<const B: usize> {
    log: CompactArchive<B>,
    program: Arc<Program>,
    calendar: Calendar<B>,
    peaks: Arena<Peak>,
    ranges: Arena<Range>,
    range_order: Vec<usize>,
    height_tails: [Option<usize>; 64],
    head: Option<usize>,
    upper: Stack,
    max_hashes: u64,
    stack_ops: u64,
    max_stack_ops: u64,
}

impl<const B: usize> Belt<B> {
    pub fn new(context: [u8; 32], program: Arc<Program>) -> Self {
        assert!(matches!(B, 2 | 3));
        assert!(program.capacity() >= 128);
        Self {
            log: CompactArchive::new(context, program.clone()), program, calendar: Calendar::new(),
            peaks: Arena::default(), ranges: Arena::default(), range_order: Vec::new(),
            height_tails: [None; 64], head: None, upper: Stack::default(),
            max_hashes: 0, stack_ops: 0, max_stack_ops: 0,
        }
    }
    pub fn archive(&self) -> &CompactArchive<B> { &self.log }
    pub fn max_append_hashes(&self) -> u64 { self.max_hashes }
    pub fn max_stack_ops(&self) -> u64 { self.max_stack_ops }
    pub fn stack_ops(&self) -> u64 { self.stack_ops }
    pub fn manager_allocated_bytes(&self) -> usize {
        size_of::<Self>() + self.calendar.allocated_bytes() + self.peaks.allocated_bytes()
            + self.ranges.allocated_bytes() + self.range_order.capacity()*size_of::<usize>()
            + self.upper.allocated_bytes()
            + self.ranges.slots.iter().flatten().map(|r| r.stack.allocated_bytes()).sum::<usize>()
    }
    pub fn allocated_bytes(&self) -> usize {
        self.log.allocated_bytes() + self.manager_allocated_bytes() + self.program.allocated_bytes()
    }
    fn split_after(&self, left: usize, height: usize) -> bool {
        let peak = self.peaks.get(left);
        assert!(peak.height >= height && peak.height-height <= 2);
        peak.height-height == 2 || peak.run == B
    }
    fn local_append(&mut self, range: usize, hash: Summary) {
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
        let before_ops = self.stack_ops;
        let old_range_count = self.range_order.len();
        let due = self.calendar.next(size);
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
            let mut hashes = [leaf_hash; B];
            let mut previous = Some(right);
            for i in (0..B).rev() {
                let id = previous.expect("complete scheduled run");
                let peak = *self.peaks.get(id);
                assert_eq!(peak.height, height-1);
                assert_eq!(peak.range, old.range);
                hashes[i] = peak.hash;
                previous = peak.prev;
                if id != right { self.peaks.remove(id); }
            }
            let hash = self.log.mountain(height, &hashes);
            let run = previous.filter(|&p| self.peaks.get(p).height == height)
                .map_or(1, |p| self.peaks.get(p).run+1);
            assert!(run <= B);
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
                let expected = if right == leaf { B-1 } else { B };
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
                self.local_pop(old.range, if right == leaf { B-1 } else { B });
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
            self.upper.append(&self.program, &mut self.log, hash);
            self.stack_ops += 1;
        }
        self.log.size = size;
        self.log.current = self.upper.root(&self.program);
        let hashes = self.log.internal_hashes()-before_hashes;
        let ops = self.stack_ops-before_ops;
        self.max_hashes = self.max_hashes.max(hashes);
        self.max_stack_ops = self.max_stack_ops.max(ops);
        // At most two local appends and three outer appends, plus a bottom join.
        assert!(hashes <= 1+5*self.program.max_joins() as u64);
        assert!(ops <= B as u64+9);
        Ok(())
    }
}
