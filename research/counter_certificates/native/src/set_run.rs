//! Live key-sorted runs with a chronological thread through first occurrences.
//! Keep these only for pending construction; old queries use compact helpers.
use std::mem::size_of;
use crate::{Hash, Interval};

const END: usize = usize::MAX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetRunError { InvalidChildren, InvalidRun, SizeOverflow, Allocation, Incomplete, Failed }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetRunEntry { pub key: Hash, pub first: usize, next: usize }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SetRunMemory { pub entries: usize, pub entry_capacity: usize, pub heap_bytes: usize, pub header_bytes: usize }

#[derive(Debug)]
pub struct SetRun { interval: Interval, entries: Vec<SetRunEntry>, head: usize }
impl SetRun {
    pub fn leaf(position: usize, key: Hash) -> Result<Self, SetRunError> {
        position.checked_add(1).ok_or(SetRunError::SizeOverflow)?;
        let mut entries = reserve(1)?;
        entries.push(SetRunEntry { key, first: position, next: END });
        Ok(Self { interval: Interval { start: position, height: 0 }, entries, head: 0 })
    }
    pub fn interval(&self) -> Interval { self.interval }
    pub fn entries(&self) -> &[SetRunEntry] { &self.entries }
    pub(crate) fn chronological_head(&self) -> usize { self.head }
    pub(crate) fn chronological_entry(&self, ordinal: usize) -> Result<(SetRunEntry, Option<usize>), SetRunError> {
        let entry = checked_entry(self, ordinal)?;
        Ok((entry, (entry.next != END).then_some(entry.next)))
    }
    pub fn chronological_positions(&self) -> SetRunPositions<'_> {
        SetRunPositions { run: self, next: self.head, remaining: self.entries.len() }
    }
    pub fn memory(&self) -> SetRunMemory {
        SetRunMemory { entries: self.entries.len(), entry_capacity: self.entries.capacity(),
            heap_bytes: self.entries.capacity() * size_of::<SetRunEntry>(), header_bytes: size_of::<Self>() }
    }
}
pub struct SetRunPositions<'a> { run: &'a SetRun, next: usize, remaining: usize }
impl Iterator for SetRunPositions<'_> {
    type Item = usize;
    fn next(&mut self) -> Option<usize> {
        if self.remaining == 0 { return None; }
        let entry = self.run.entries.get(self.next)?;
        self.next = entry.next; self.remaining -= 1;
        Some(entry.first)
    }
    fn size_hint(&self) -> (usize, Option<usize>) { (self.remaining, Some(self.remaining)) }
}
impl ExactSizeIterator for SetRunPositions<'_> {}

fn reserve<T>(length: usize) -> Result<Vec<T>, SetRunError> {
    length.checked_mul(size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(SetRunError::SizeOverflow)?;
    let mut values = Vec::new(); values.try_reserve_exact(length).map_err(|_| SetRunError::Allocation)?; Ok(values)
}
fn valid_header(run: &SetRun) -> bool {
    let Some(end) = run.interval.end() else { return false; };
    !run.entries.is_empty() && run.entries.len() <= end - run.interval.start
        && run.entries.get(run.head).is_some_and(|entry| entry.first == run.interval.start)
}
fn checked_entry(run: &SetRun, index: usize) -> Result<SetRunEntry, SetRunError> {
    let entry = *run.entries.get(index).ok_or(SetRunError::InvalidRun)?;
    if (index > 0 && run.entries[index - 1].key >= entry.key)
        || entry.first < run.interval.start || entry.first >= run.interval.end().ok_or(SetRunError::InvalidRun)?
        || (entry.next != END && entry.next >= run.entries.len()) {
        return Err(SetRunError::InvalidRun);
    }
    Ok(entry)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetRunStage { Reserve, Merge, LeftOrder, RightOrder, Finish, Complete, Failed }
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SetRunWork {
    pub steps: usize, pub allocations: usize, pub output_rows: usize,
    pub child_key_reads: usize, pub consumed_rows: usize, pub chronology_rows: usize,
    pub linked_rows: usize,
    /// Child/parent/mapping heap capacities; inline headers, allocator metadata
    /// and allocation/free latency are separate.
    pub input_capacity_bytes: usize, pub peak_heap_bytes: usize,
}

/// Resumable stable key merge followed by two chronological traversals.
/// With child key counts L/R and union size d, exactly d+L+R+2 successful
/// steps are used. Temporary maps and child runs are dropped at finalization.
#[derive(Debug)]
pub struct SetRunBuilder {
    interval: Interval,
    left: Option<SetRun>, right: Option<SetRun>,
    left_map: Vec<usize>, right_map: Vec<usize>, rows: Vec<SetRunEntry>,
    a: usize, b: usize, current: usize, visited: usize, previous_first: Option<usize>,
    head: usize, tail: usize,
    stage: SetRunStage, result: Option<SetRun>, work: SetRunWork,
}
impl SetRunBuilder {
    pub fn new(left: SetRun, right: SetRun) -> Result<Self, SetRunError> {
        let interval = Interval { start: left.interval.start,
            height: left.interval.height.checked_add(1).ok_or(SetRunError::SizeOverflow)? };
        if interval.children() != Some((left.interval, right.interval)) { return Err(SetRunError::InvalidChildren); }
        if !valid_header(&left) || !valid_header(&right) { return Err(SetRunError::InvalidRun); }
        let capacity = left.entries.len().checked_add(right.entries.len()).ok_or(SetRunError::SizeOverflow)?;
        capacity.checked_mul(size_of::<SetRunEntry>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(SetRunError::SizeOverflow)?;
        let input_capacity_bytes = left.memory().heap_bytes.checked_add(right.memory().heap_bytes).ok_or(SetRunError::SizeOverflow)?;
        Ok(Self { interval, left: Some(left), right: Some(right), left_map: Vec::new(), right_map: Vec::new(), rows: Vec::new(),
            a: 0, b: 0, current: END, visited: 0, previous_first: None, head: END, tail: END,
            stage: SetRunStage::Reserve, result: None,
            work: SetRunWork { input_capacity_bytes, peak_heap_bytes: input_capacity_bytes, ..Default::default() } })
    }
    pub fn stage(&self) -> SetRunStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == SetRunStage::Complete }
    pub fn run(&self) -> Option<&SetRun> { self.result.as_ref() }
    pub fn work(&self) -> SetRunWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.left.as_ref().map_or(0, |run| run.memory().heap_bytes)
            + self.right.as_ref().map_or(0, |run| run.memory().heap_bytes)
            + self.rows.capacity() * size_of::<SetRunEntry>()
            + (self.left_map.capacity() + self.right_map.capacity()) * size_of::<usize>()
            + self.result.as_ref().map_or(0, |run| run.memory().heap_bytes)
    }
    pub fn advance(&mut self, budget: usize) -> Result<usize, SetRunError> {
        if self.stage == SetRunStage::Failed { return Err(SetRunError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            self.work.steps = self.work.steps.checked_add(1).ok_or_else(|| { self.stage = SetRunStage::Failed; SetRunError::SizeOverflow })?;
            let result = self.step();
            self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(self.heap_bytes());
            if let Err(error) = result { self.stage = SetRunStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    fn link(&mut self, index: usize) -> Result<(), SetRunError> {
        let first = self.rows.get(index).ok_or(SetRunError::InvalidRun)?.first;
        if self.tail == END { self.head = index; }
        else {
            let previous = self.rows.get_mut(self.tail).ok_or(SetRunError::InvalidRun)?;
            if previous.first >= first || previous.next != END { return Err(SetRunError::InvalidRun); }
            previous.next = index;
        }
        self.tail = index; self.work.linked_rows += 1; Ok(())
    }
    fn chronology_step(&mut self, right: bool) -> Result<SetRunStage, SetRunError> {
        let child = if right { self.right.as_ref() } else { self.left.as_ref() }.unwrap();
        let entry = checked_entry(child, self.current)?;
        let length = child.entries.len();
        if self.visited >= length || self.previous_first.is_some_and(|previous| previous >= entry.first) {
            return Err(SetRunError::InvalidRun);
        }
        let map = if right { &self.right_map } else { &self.left_map };
        let mapped = *map.get(self.current).ok_or(SetRunError::InvalidRun)?;
        if mapped != END { self.link(mapped)?; }
        self.work.chronology_rows += 1; self.visited += 1; self.previous_first = Some(entry.first);
        if entry.next == END {
            if self.visited != length { return Err(SetRunError::InvalidRun); }
            if right {
                if self.work.linked_rows != self.rows.len() { return Err(SetRunError::InvalidRun); }
                Ok(SetRunStage::Finish)
            } else {
                self.current = self.right.as_ref().unwrap().head; self.visited = 0; self.previous_first = None;
                Ok(SetRunStage::RightOrder)
            }
        } else {
            if self.visited == length { return Err(SetRunError::InvalidRun); }
            self.current = entry.next;
            Ok(if right { SetRunStage::RightOrder } else { SetRunStage::LeftOrder })
        }
    }
    fn step(&mut self) -> Result<(), SetRunError> {
        use SetRunStage as S;
        self.stage = match self.stage {
            S::Reserve => {
                let (a, b) = (self.left.as_ref().unwrap().entries.len(), self.right.as_ref().unwrap().entries.len());
                self.rows = reserve(a + b)?; self.left_map = reserve(a)?; self.right_map = reserve(b)?;
                self.work.allocations += 3; S::Merge
            }
            S::Merge => {
                let (left, right) = (self.left.as_ref().unwrap(), self.right.as_ref().unwrap());
                let a = if self.a < left.entries.len() { self.work.child_key_reads += 1; Some(checked_entry(left, self.a)?) } else { None };
                let b = if self.b < right.entries.len() { self.work.child_key_reads += 1; Some(checked_entry(right, self.b)?) } else { None };
                let index = self.rows.len();
                let chosen = match (a, b) {
                    (Some(a), Some(b)) if a.key == b.key => {
                        self.left_map.push(index); self.right_map.push(END); self.a += 1; self.b += 1;
                        self.work.consumed_rows += 2; a
                    }
                    (Some(a), b) if b.is_none_or(|b| a.key < b.key) => {
                        self.left_map.push(index); self.a += 1; self.work.consumed_rows += 1; a
                    }
                    (_, Some(b)) => { self.right_map.push(index); self.b += 1; self.work.consumed_rows += 1; b }
                    _ => return Err(SetRunError::InvalidRun),
                };
                self.rows.push(SetRunEntry { next: END, ..chosen }); self.work.output_rows += 1;
                if self.a == left.entries.len() && self.b == right.entries.len() {
                    self.current = left.head; S::LeftOrder
                } else { S::Merge }
            }
            S::LeftOrder => self.chronology_step(false)?,
            S::RightOrder => self.chronology_step(true)?,
            S::Finish => {
                self.left = None; self.right = None; self.left_map = Vec::new(); self.right_map = Vec::new();
                self.result = Some(SetRun { interval: self.interval, entries: std::mem::take(&mut self.rows), head: self.head });
                S::Complete
            }
            S::Complete => unreachable!("completed run is not stepped"),
            S::Failed => return Err(SetRunError::Failed),
        };
        Ok(())
    }
    pub fn finish(self) -> Result<SetRun, SetRunError> {
        match self.stage {
            SetRunStage::Complete => Ok(self.result.expect("completed run")),
            SetRunStage::Failed => Err(SetRunError::Failed),
            _ => Err(SetRunError::Incomplete),
        }
    }
}

#[cfg(test)]
#[path = "set_run_tests.rs"]
mod tests;
