//! Resumable Elias--Fano selection of chronological source representatives.
//! Prover helper only. Input ordering must come from the caller's live merge;
//! no source authentication, historical archive, or complete scheduler here.
use std::mem::size_of;
use ats_grouped_catalog_research::{SelectBuilder, SelectBuildStage, SelectBuildWork, SelectError, SelectIndex};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepresentativeError { Empty, InvalidPositions, SizeOverflow, Allocation, Incomplete, Failed }

impl From<SelectError> for RepresentativeError {
    fn from(error: SelectError) -> Self {
        match error {
            SelectError::InvalidPositions => Self::InvalidPositions,
            SelectError::SizeOverflow => Self::SizeOverflow,
            SelectError::IncompleteBuild => Self::Incomplete,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepresentativeStage { ReserveLow, ZeroLow, Encode, StartSelect, Select, Finish, Complete, Failed }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RepresentativeWork {
    pub steps: usize,
    pub positions: usize,
    pub low_words: usize,
    pub low_allocations: usize,
    pub select: SelectBuildWork,
    /// All owned vector/directory heap capacities, including transferred input.
    /// Inline builder/output headers and allocator/free latency are separate.
    pub peak_heap_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RepresentativeMemory {
    pub count: usize,
    pub low_width: u32,
    pub low_bits: usize,
    pub high_bits: usize,
    pub padded_high_bits: usize,
    pub select_payload_bits: usize,
    pub heap_bytes: usize,
    pub header_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct RepresentativeIndex {
    universe: usize,
    count: usize,
    width: u32,
    high_length: usize,
    low: Vec<u64>,
    high: SelectIndex,
}

impl RepresentativeIndex {
    pub fn new(universe: usize, positions: Vec<usize>) -> Result<(Self, RepresentativeWork), RepresentativeError> {
        let mut builder = RepresentativeBuilder::new(universe, positions)?;
        builder.advance(usize::MAX)?;
        let work = builder.work();
        Ok((builder.finish()?, work))
    }
    pub fn len(&self) -> usize { self.count }
    pub fn is_empty(&self) -> bool { self.count == 0 }
    pub fn universe(&self) -> usize { self.universe }
    pub fn select(&self, rank: usize) -> Option<usize> {
        let high = self.high.select(rank)?.checked_sub(rank)?;
        let low = if self.width == 0 { 0 } else {
            let start = rank.checked_mul(self.width as usize)?;
            let offset = start % 64;
            let mut value = self.low.get(start / 64)? >> offset;
            if offset + self.width as usize > 64 { value |= self.low.get(start / 64 + 1)? << (64 - offset); }
            (value & (u64::MAX >> (64 - self.width))) as usize
        };
        let position = high.checked_shl(self.width)?.checked_add(low)?;
        (position < self.universe).then_some(position)
    }
    pub fn memory(&self) -> RepresentativeMemory {
        RepresentativeMemory { count: self.count, low_width: self.width,
            low_bits: self.count * self.width as usize, high_bits: self.high_length,
            padded_high_bits: self.high.len(), select_payload_bits: self.high.payload_bits(),
            heap_bytes: self.low.capacity() * size_of::<u64>() + self.high.allocated_heap_bytes(),
            header_bytes: size_of::<Self>() }
    }
}

/// Each successful job uses exactly d+ceil(db/64)+S+6 service steps, where
/// S is the existing SelectBuilder's complete step count on a universe <6d.
/// Constructor and finish do no input scan. Explicit allocation calls do not
/// promise bounded allocator/free latency. Invalid input permanently fails.
#[derive(Debug)]
pub struct RepresentativeBuilder {
    universe: usize,
    count: usize,
    width: u32,
    high_length: usize,
    padded: usize,
    words: usize,
    positions: Vec<usize>,
    previous: Option<usize>,
    cursor: usize,
    low: Vec<u64>,
    select: Option<SelectBuilder>,
    result: Option<RepresentativeIndex>,
    stage: RepresentativeStage,
    work: RepresentativeWork,
}

impl RepresentativeBuilder {
    pub fn new(universe: usize, positions: Vec<usize>) -> Result<Self, RepresentativeError> {
        let count = positions.len();
        if count == 0 { return Err(RepresentativeError::Empty); }
        if count > universe { return Err(RepresentativeError::InvalidPositions); }
        let width = usize::BITS - (universe / count).leading_zeros() - 1;
        let bits = count.checked_mul(width as usize).ok_or(RepresentativeError::SizeOverflow)?;
        let words = bits.div_ceil(64);
        words.checked_mul(size_of::<u64>()).filter(|&n| n <= isize::MAX as usize)
            .ok_or(RepresentativeError::SizeOverflow)?;
        let high_length = ((universe - 1) >> width).checked_add(count).ok_or(RepresentativeError::SizeOverflow)?;
        let padded = high_length.checked_next_power_of_two().ok_or(RepresentativeError::SizeOverflow)?;
        let peak_heap_bytes = positions.capacity() * size_of::<usize>();
        Ok(Self { universe, count, width, high_length, padded, words, positions, previous: None,
            cursor: 0, low: Vec::new(), select: None, result: None, stage: RepresentativeStage::ReserveLow,
            work: RepresentativeWork { peak_heap_bytes, ..Default::default() } })
    }
    pub fn stage(&self) -> RepresentativeStage { self.stage }
    pub fn select_stage(&self) -> Option<SelectBuildStage> { self.select.as_ref().map(SelectBuilder::stage) }
    pub fn complete(&self) -> bool { self.stage == RepresentativeStage::Complete }
    pub fn index(&self) -> Option<&RepresentativeIndex> { self.result.as_ref() }
    pub fn work(&self) -> RepresentativeWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.positions.capacity() * size_of::<usize>() + self.low.capacity() * size_of::<u64>()
            + self.select.as_ref().map_or(0, SelectBuilder::allocated_heap_bytes)
            + self.result.as_ref().map_or(0, |index| index.memory().heap_bytes)
    }
    pub fn advance(&mut self, budget: usize) -> Result<usize, RepresentativeError> {
        if self.stage == RepresentativeStage::Failed { return Err(RepresentativeError::Failed); }
        let mut used = 0;
        while used < budget && !self.complete() {
            self.work.steps = self.work.steps.checked_add(1).ok_or_else(|| {
                self.stage = RepresentativeStage::Failed; RepresentativeError::SizeOverflow
            })?;
            let result = self.step();
            self.work.peak_heap_bytes = self.work.peak_heap_bytes.max(self.heap_bytes());
            if let Err(error) = result { self.stage = RepresentativeStage::Failed; return Err(error); }
            used += 1;
        }
        Ok(used)
    }
    fn step(&mut self) -> Result<(), RepresentativeError> {
        use RepresentativeStage as S;
        self.stage = match self.stage {
            S::ReserveLow => {
                self.low.try_reserve_exact(self.words).map_err(|_| RepresentativeError::Allocation)?;
                self.work.low_allocations += usize::from(self.words > 0);
                S::ZeroLow
            }
            S::ZeroLow => {
                if self.low.len() == self.words { S::Encode }
                else { self.low.push(0); self.work.low_words += 1; S::ZeroLow }
            }
            S::Encode => {
                if self.cursor == self.count { S::StartSelect }
                else {
                    let position = self.positions[self.cursor];
                    if position >= self.universe || self.previous.is_some_and(|p| p >= position) {
                        return Err(RepresentativeError::InvalidPositions);
                    }
                    if self.width > 0 {
                        let low = position as u64 & (u64::MAX >> (64 - self.width));
                        let start = self.cursor * self.width as usize;
                        let offset = start % 64;
                        self.low[start / 64] |= low << offset;
                        if offset + self.width as usize > 64 { self.low[start / 64 + 1] |= low >> (64 - offset); }
                    }
                    self.positions[self.cursor] = (position >> self.width) + self.cursor;
                    self.previous = Some(position);
                    self.cursor += 1; self.work.positions += 1;
                    S::Encode
                }
            }
            S::StartSelect => {
                self.select = Some(SelectBuilder::new(self.padded, std::mem::take(&mut self.positions))?);
                S::Select
            }
            S::Select => {
                let builder = self.select.as_mut().expect("started select");
                if builder.is_complete() { S::Finish }
                else { builder.advance(1)?; self.work.select = builder.work(); S::Select }
            }
            S::Finish => {
                let high = self.select.take().expect("completed select").finish()?;
                self.result = Some(RepresentativeIndex { universe: self.universe, count: self.count,
                    width: self.width, high_length: self.high_length, low: std::mem::take(&mut self.low), high });
                S::Complete
            }
            S::Complete => unreachable!("completed builder is not stepped"),
            S::Failed => return Err(RepresentativeError::Failed),
        };
        Ok(())
    }
    pub fn finish(self) -> Result<RepresentativeIndex, RepresentativeError> {
        match self.stage {
            RepresentativeStage::Complete => Ok(self.result.expect("completed representatives")),
            RepresentativeStage::Failed => Err(RepresentativeError::Failed),
            _ => Err(RepresentativeError::Incomplete),
        }
    }
}

#[cfg(test)]
#[path = "representatives_tests.rs"]
mod tests;
