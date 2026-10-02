//! Bounded service for the existing immutable-oracle cycle shortcut index.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InverseBuildStage {
    ReserveScratch, ZeroWords, ZeroBack, ScanStart, Walk, Sample,
    ReserveEncoding, ZeroPointers, Rank, Pack, Finish, Complete, Failed,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InverseJobWork {
    pub steps: usize, pub allocations: usize, pub bit_words: usize, pub initialized_back: usize,
    pub start_inspections: usize, pub pointer_words: usize, pub rank_entries: usize, pub packed_inspections: usize,
    pub build: InverseBuildWork,
    /// Builder-owned vector capacities only. Caller oracle storage, inline job
    /// and helper headers, stack locals, allocator metadata and RSS are separate.
    pub peak_heap_bytes: usize,
}
fn reserved<T>(length: usize) -> Result<Vec<T>, InverseIndexError> {
    length.checked_mul(size_of::<T>()).filter(|&n| n <= isize::MAX as usize).ok_or(InverseIndexError::SizeOverflow)?;
    let mut values = Vec::new(); values.try_reserve_exact(length).map_err(|_| InverseIndexError::Allocation)?; Ok(values)
}

/// The caller's forward oracle must be immutable across service calls and
/// queries. Each service step performs constant native work and at most one
/// oracle evaluation, whose actual cost is external. Explicit reservations
/// exclude allocator/free latency. No synchronous scan occurs in new/finish.
/// With d elements, W=ceil(d/64), K shortcuts and P packed pointer words, the
/// exact successful service count is 4d+2W+K+P+4, including the empty case.
#[derive(Debug)]
pub struct ImplicitInverseBuilder {
    length: usize, stride: usize, width: u32, words: usize, stage: InverseBuildStage,
    seen: Vec<u64>, marks: Vec<u64>, back: Vec<usize>, cycle: Vec<usize>, pointers: Vec<u64>, rank: Vec<usize>,
    next_start: usize, start: usize, at: usize, offset: usize, previous: usize,
    pointer_words: usize, cursor: usize, packed: usize, result: Option<ImplicitInverseIndex>, work: InverseJobWork,
}
impl ImplicitInverseBuilder {
    pub fn new(length: usize, stride: usize) -> Result<Self, InverseIndexError> {
        if stride == 0 { return Err(InverseIndexError::ZeroStride); }
        length.checked_mul(size_of::<usize>()).filter(|&n| n <= isize::MAX as usize).ok_or(InverseIndexError::SizeOverflow)?;
        let width = usize::BITS - length.saturating_sub(1).leading_zeros(); let words = length.div_ceil(64);
        Ok(Self { length, stride, width, words, stage: InverseBuildStage::ReserveScratch,
            seen: Vec::new(), marks: Vec::new(), back: Vec::new(), cycle: Vec::new(), pointers: Vec::new(), rank: Vec::new(),
            next_start: 0, start: 0, at: 0, offset: 0, previous: 0, pointer_words: 0, cursor: 0, packed: 0,
            result: None, work: InverseJobWork::default() })
    }
    pub fn stage(&self) -> InverseBuildStage { self.stage }
    pub fn complete(&self) -> bool { self.stage == InverseBuildStage::Complete }
    pub fn index(&self) -> Option<&ImplicitInverseIndex> { self.result.as_ref() }
    pub fn work(&self) -> InverseJobWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        (self.seen.capacity() + self.marks.capacity() + self.pointers.capacity()) * size_of::<u64>()
            + (self.back.capacity() + self.cycle.capacity() + self.rank.capacity()) * size_of::<usize>()
            + self.result.as_ref().map_or(0, |index| index.memory().heap_bytes)
    }
    pub fn advance(&mut self, budget: usize, mut forward: impl FnMut(usize) -> Option<usize>) -> Result<usize, InverseIndexError> {
        if self.stage == InverseBuildStage::Failed { return Err(InverseIndexError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            used += 1; self.work.steps += 1;
            let result = self.step(&mut forward); self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(self.heap_bytes());
            if let Err(error) = result { self.stage = InverseBuildStage::Failed; return Err(error); }
        }
        Ok(used)
    }
    fn next_scan(&self) -> InverseBuildStage {
        if self.next_start == self.length { InverseBuildStage::ReserveEncoding } else { InverseBuildStage::ScanStart }
    }
    fn step(&mut self, forward: &mut impl FnMut(usize) -> Option<usize>) -> Result<(), InverseIndexError> {
        use InverseBuildStage as S;
        self.stage = match self.stage {
            S::ReserveScratch => {
                self.seen = reserved(self.words)?; self.work.allocations += usize::from(self.words > 0);
                self.marks = reserved(self.words)?; self.work.allocations += usize::from(self.words > 0);
                self.back = reserved(self.length)?; self.work.allocations += usize::from(self.length > 0);
                self.cycle = reserved(self.length)?; self.work.allocations += usize::from(self.length > 0);
                if self.words == 0 { S::ReserveEncoding } else { S::ZeroWords }
            }
            S::ZeroWords => {
                self.seen.push(0); self.marks.push(0); self.work.bit_words += 1;
                if self.seen.len() == self.words { S::ZeroBack } else { S::ZeroWords }
            }
            S::ZeroBack => {
                self.back.push(self.length); self.work.initialized_back += 1;
                if self.back.len() == self.length { S::ScanStart } else { S::ZeroBack }
            }
            S::ScanStart => {
                let start = self.next_start; self.next_start += 1; self.work.start_inspections += 1;
                if bit(&self.seen, start) { self.next_scan() }
                else { self.cycle.clear(); self.start = start; self.at = start; S::Walk }
            }
            S::Walk => {
                if bit(&self.seen, self.at) { return Err(InverseIndexError::Invariant); }
                mark(&mut self.seen, self.at); self.cycle.push(self.at); self.work.build.forward_evaluations += 1;
                // User code may unwind after these private mutations. Leave the
                // job poisoned unless the complete step returns successfully.
                self.stage = S::Failed;
                let next = forward(self.at).ok_or(InverseIndexError::Unavailable)?;
                if next >= self.length { return Err(InverseIndexError::NotPermutation); }
                if !bit(&self.seen, next) { self.at = next; S::Walk }
                else {
                    if next != self.start { return Err(InverseIndexError::NotPermutation); }
                    self.work.build.cycles += 1;
                    if self.cycle.len() < self.stride { self.cycle.clear(); self.next_scan() }
                    else {
                        self.work.build.sampled_cycles += 1; self.offset = 0;
                        self.previous = self.cycle[((self.cycle.len() - 1) / self.stride) * self.stride]; S::Sample
                    }
                }
            }
            S::Sample => {
                let vertex = self.cycle[self.offset]; mark(&mut self.marks, vertex); self.back[vertex] = self.previous;
                self.previous = vertex; self.work.build.shortcuts += 1;
                if self.stride >= self.cycle.len() - self.offset { self.cycle.clear(); self.next_scan() }
                else { self.offset += self.stride; S::Sample }
            }
            S::ReserveEncoding => {
                self.seen = Vec::new(); self.cycle = Vec::new();
                self.pointer_words = self.work.build.shortcuts.checked_mul(self.width as usize).ok_or(InverseIndexError::SizeOverflow)?.div_ceil(64);
                self.pointers = reserved(self.pointer_words)?; self.work.allocations += usize::from(self.pointer_words > 0);
                self.rank = reserved(self.words.checked_add(1).ok_or(InverseIndexError::SizeOverflow)?)?; self.work.allocations += 1;
                if self.pointer_words == 0 { S::Rank } else { S::ZeroPointers }
            }
            S::ZeroPointers => {
                self.pointers.push(0); self.work.pointer_words += 1;
                if self.pointers.len() == self.pointer_words { S::Rank } else { S::ZeroPointers }
            }
            S::Rank => {
                let i = self.rank.len(); let value = if i == 0 { 0 } else { self.rank[i - 1] + self.marks[i - 1].count_ones() as usize };
                self.rank.push(value); self.work.rank_entries += 1;
                if i == self.words { if self.length == 0 { S::Finish } else { S::Pack } } else { S::Rank }
            }
            S::Pack => {
                let previous = self.back[self.cursor];
                if previous != self.length {
                    if previous >= self.length || self.packed >= self.work.build.shortcuts { return Err(InverseIndexError::Invariant); }
                    set_field(&mut self.pointers, self.width, self.packed, previous); self.packed += 1;
                }
                self.cursor += 1; self.work.packed_inspections += 1;
                if self.cursor == self.length { S::Finish } else { S::Pack }
            }
            S::Finish => {
                if self.packed != self.work.build.shortcuts || self.rank.last().copied() != Some(self.work.build.shortcuts)
                    || self.work.build.forward_evaluations != self.length { return Err(InverseIndexError::Invariant); }
                self.back = Vec::new();
                self.result = Some(ImplicitInverseIndex { length: self.length, stride: self.stride, width: self.width,
                    marks: std::mem::take(&mut self.marks), rank: std::mem::take(&mut self.rank), pointers: std::mem::take(&mut self.pointers) }); S::Complete
            }
            S::Complete | S::Failed => unreachable!("inactive inverse builder"),
        };
        Ok(())
    }
    pub fn finish(self) -> Result<ImplicitInverseIndex, InverseIndexError> {
        if self.stage == InverseBuildStage::Failed { return Err(InverseIndexError::Failed); }
        self.result.ok_or(InverseIndexError::Incomplete)
    }
}

#[cfg(test)]
#[path = "implicit_inverse_build_tests.rs"]
mod tests;
