use crate::bits::{BitBuffer, mask};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectError {
    InvalidPositions,
    SizeOverflow,
    IncompleteBuild,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectKind {
    Empty,
    Identity,
    Word,
    Directory,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SelectLayout {
    pub superblocks: usize,
    pub long_superblocks: usize,
    pub subblock_slots: usize,
    pub long_subblocks: usize,
    pub superblock_ones: usize,
    pub subblock_ones: usize,
    pub short_window: usize,
}

#[derive(Clone, Debug)]
struct Packed {
    data: BitBuffer,
    width: u32,
}

impl Packed {
    fn unallocated(count: usize, width: u32) -> Result<Self, SelectError> {
        let bits = count.checked_mul(width as usize).ok_or(SelectError::SizeOverflow)?;
        Ok(Self { data: BitBuffer { words: Vec::new(), len: bits }, width })
    }

    #[cfg(test)]
    fn new(count: usize, width: u32) -> Result<Self, SelectError> {
        let bits = count.checked_mul(width as usize).ok_or(SelectError::SizeOverflow)?;
        let mut data = BitBuffer::default();
        data.extend_zeroed(bits).ok_or(SelectError::SizeOverflow)?;
        Ok(Self { data, width })
    }

    fn get(&self, index: usize) -> usize {
        self.data.read(index * self.width as usize, self.width) as usize
    }

    fn set(&mut self, index: usize, value: usize) {
        self.data.write(index * self.width as usize, self.width, value as u64);
    }

    fn heap_bytes(&self) -> usize { self.data.words.capacity() * 8 }
}

#[derive(Clone, Debug)]
struct Flags {
    bits: BitBuffer,
    prefix: Vec<usize>,
}

impl Flags {
    fn unallocated(count: usize) -> Self {
        Self { bits: BitBuffer { words: Vec::new(), len: count }, prefix: Vec::new() }
    }

    #[cfg(test)]
    fn new(count: usize) -> Result<Self, SelectError> {
        let mut bits = BitBuffer::default();
        bits.extend_zeroed(count).ok_or(SelectError::SizeOverflow)?;
        Ok(Self { bits, prefix: Vec::new() })
    }

    fn set(&mut self, index: usize) { self.bits.write(index, 1, 1); }
    fn get(&self, index: usize) -> bool { self.bits.read(index, 1) != 0 }

    #[cfg(test)]
    fn finish(&mut self) {
        self.prefix = Vec::with_capacity(self.bits.words.len() + 1);
        self.prefix.push(0);
        for &word in &self.bits.words {
            self.prefix.push(self.prefix.last().unwrap() + word.count_ones() as usize);
        }
    }

    fn rank_before(&self, index: usize) -> usize {
        assert!(index <= self.bits.len);
        let word = index / 64;
        let low = self.bits.words.get(word).copied().unwrap_or(0) & mask((index % 64) as u32);
        self.prefix[word] + low.count_ones() as usize
    }

    fn payload_bits(&self) -> usize { self.bits.len + self.prefix.len() * usize::BITS as usize }
    fn heap_bytes(&self) -> usize {
        self.bits.words.capacity() * 8 + self.prefix.capacity() * std::mem::size_of::<usize>()
    }
}

fn select_word(mut word: u64, mut rank: usize) -> usize {
    assert!(rank < word.count_ones() as usize);
    let mut position = 0;
    for half in [32, 16, 8, 4, 2, 1] {
        let before = (word & mask(half)).count_ones() as usize;
        if rank >= before {
            word >>= half;
            position += half as usize;
            rank -= before;
        }
    }
    position
}

#[derive(Clone, Debug)]
struct Directory {
    layout: SelectLayout,
    slots_per_super: usize,
    raw: Flags,
    bases: Packed,
    sub_bases: Packed,
    long_super_positions: Packed,
    long_sub_positions: Packed,
    super_flags: Flags,
    sub_flags: Flags,
}

impl Directory {
    fn unallocated(length: usize, plan: &DirectoryPlan) -> Result<Self, SelectError> {
        let layout = plan.layout;
        Ok(Self {
            layout, slots_per_super: plan.slots_per_super, raw: Flags::unallocated(length),
            bases: Packed::unallocated(layout.superblocks, plan.height)?,
            sub_bases: Packed::unallocated(layout.subblock_slots, plan.offset_width)?,
            long_super_positions: Packed::unallocated(layout.long_superblocks.checked_mul(layout.superblock_ones)
                .ok_or(SelectError::SizeOverflow)?, plan.height)?,
            long_sub_positions: Packed::unallocated(layout.long_subblocks.checked_mul(layout.subblock_ones)
                .ok_or(SelectError::SizeOverflow)?, plan.offset_width)?,
            super_flags: Flags::unallocated(layout.superblocks),
            sub_flags: Flags::unallocated(layout.subblock_slots),
        })
    }

    fn buffer_mut(&mut self, index: usize) -> &mut BitBuffer {
        match index {
            0 => &mut self.raw.bits,
            1 => &mut self.bases.data,
            2 => &mut self.sub_bases.data,
            3 => &mut self.long_super_positions.data,
            4 => &mut self.long_sub_positions.data,
            5 => &mut self.super_flags.bits,
            6 => &mut self.sub_flags.bits,
            _ => unreachable!("seven packed buffers"),
        }
    }

    fn flags_mut(&mut self, index: usize) -> &mut Flags {
        match index {
            0 => &mut self.raw,
            1 => &mut self.super_flags,
            2 => &mut self.sub_flags,
            _ => unreachable!("three flag directories"),
        }
    }

    fn reserve_one(&mut self, index: usize) -> bool {
        let buffer = match index {
            0 => Some(0), 2 => Some(1), 3 => Some(2), 4 => Some(3),
            5 => Some(4), 6 => Some(5), 8 => Some(6),
            1 | 7 | 9 => None,
            _ => unreachable!("ten backing vectors"),
        };
        if let Some(buffer) = buffer {
            let buffer = self.buffer_mut(buffer);
            let words = buffer.len.div_ceil(64);
            buffer.words = Vec::with_capacity(words);
            words != 0
        } else {
            let flags = self.flags_mut(match index { 1 => 0, 7 => 1, 9 => 2, _ => unreachable!() });
            let count = flags.bits.len.div_ceil(64) + 1;
            flags.prefix = Vec::with_capacity(count);
            true
        }
    }

    #[cfg(test)]
    fn new(length: usize, positions: &[usize]) -> Result<Self, SelectError> {
        let h = usize::BITS - length.leading_zeros();
        let super_ones = (h as usize).pow(2);
        let log_h = usize::BITS - (h as usize).leading_zeros();
        let sub_ones = (h / log_h).max(1) as usize;
        let short_window = (h / 2).max(1) as usize;
        let long_span = super_ones * super_ones;
        let superblocks = positions.len().div_ceil(super_ones);
        let slots_per_super = super_ones.div_ceil(sub_ones);
        let subblock_slots = superblocks.checked_mul(slots_per_super).ok_or(SelectError::SizeOverflow)?;
        let offset_width = usize::BITS - (length.min(long_span) - 1).leading_zeros();
        let mut long_superblocks = 0;
        let mut long_subblocks = 0;
        for block in positions.chunks(super_ones) {
            if block[block.len() - 1] - block[0] + 1 > long_span {
                long_superblocks += 1;
            } else {
                for sub in block.chunks(sub_ones) {
                    if sub[sub.len() - 1] - sub[0] + 1 > short_window {
                        long_subblocks += 1;
                    }
                }
            }
        }
        let layout = SelectLayout { superblocks, long_superblocks, subblock_slots,
            long_subblocks, superblock_ones: super_ones, subblock_ones: sub_ones, short_window };
        let raw = Flags::new(length)?;
        let mut result = Self {
            layout, slots_per_super, raw,
            bases: Packed::new(superblocks, h)?,
            sub_bases: Packed::new(subblock_slots, offset_width)?,
            long_super_positions: Packed::new(long_superblocks.checked_mul(super_ones)
                                              .ok_or(SelectError::SizeOverflow)?, h)?,
            long_sub_positions: Packed::new(long_subblocks.checked_mul(sub_ones)
                                            .ok_or(SelectError::SizeOverflow)?, offset_width)?,
            super_flags: Flags::new(superblocks)?,
            sub_flags: Flags::new(subblock_slots)?,
        };
        for &position in positions { result.raw.set(position); }
        result.raw.finish();
        let (mut super_row, mut sub_row) = (0, 0);
        for (i, block) in positions.chunks(super_ones).enumerate() {
            let base = block[0];
            result.bases.set(i, base);
            if block[block.len() - 1] - base + 1 > long_span {
                result.super_flags.set(i);
                for (j, &position) in block.iter().enumerate() {
                    result.long_super_positions.set(super_row * super_ones + j, position);
                }
                super_row += 1;
            } else {
                for (j, sub) in block.chunks(sub_ones).enumerate() {
                    let slot = i * slots_per_super + j;
                    result.sub_bases.set(slot, sub[0] - base);
                    if sub[sub.len() - 1] - sub[0] + 1 > short_window {
                        result.sub_flags.set(slot);
                        for (k, &position) in sub.iter().enumerate() {
                            result.long_sub_positions.set(sub_row * sub_ones + k, position - base);
                        }
                        sub_row += 1;
                    }
                }
            }
        }
        assert_eq!((super_row, sub_row), (long_superblocks, long_subblocks));
        result.super_flags.finish();
        result.sub_flags.finish();
        Ok(result)
    }

    fn select(&self, rank: usize) -> usize {
        let superblock = rank / self.layout.superblock_ones;
        let within = rank % self.layout.superblock_ones;
        if self.super_flags.get(superblock) {
            let row = self.super_flags.rank_before(superblock);
            return self.long_super_positions.get(row * self.layout.superblock_ones + within);
        }
        let base = self.bases.get(superblock);
        let subblock = superblock * self.slots_per_super + within / self.layout.subblock_ones;
        let local_rank = within % self.layout.subblock_ones;
        if self.sub_flags.get(subblock) {
            let row = self.sub_flags.rank_before(subblock);
            return base + self.long_sub_positions.get(row * self.layout.subblock_ones + local_rank);
        }
        let start = base + self.sub_bases.get(subblock);
        let bits = self.layout.short_window.min(self.raw.bits.len - start) as u32;
        start + select_word(self.raw.bits.read(start, bits), local_rank)
    }

    fn payload_bits(&self) -> usize {
        self.raw.payload_bits() + self.bases.data.len + self.sub_bases.data.len
            + self.long_super_positions.data.len + self.long_sub_positions.data.len
            + self.super_flags.payload_bits() + self.sub_flags.payload_bits()
    }

    fn heap_bytes(&self) -> usize {
        std::mem::size_of::<Self>() + self.raw.heap_bytes()
            + self.bases.heap_bytes() + self.sub_bases.heap_bytes()
            + self.long_super_positions.heap_bytes() + self.long_sub_positions.heap_bytes()
            + self.super_flags.heap_bytes() + self.sub_flags.heap_bytes()
    }
}

#[derive(Clone, Debug)]
enum Storage {
    Empty,
    Identity,
    Word(u64),
    Directory(Box<Directory>),
}

/// Static 64-bit select component. The synchronous constructor drives SelectBuilder.
/// `select(j)` returns the position of the zero-based j-th one.
#[derive(Clone, Debug)]
pub struct SelectIndex {
    length: usize,
    ones: usize,
    storage: Storage,
}

impl SelectIndex {
    pub fn new(length: usize, positions: &[usize]) -> Result<Self, SelectError> {
        Self::new_owned(length, positions.to_vec()).map(|(index, _)| index)
    }

    /// Ownership avoids copying the caller's prepared group-start positions.
    pub fn new_owned(length: usize, positions: Vec<usize>) -> Result<(Self, SelectBuildWork), SelectError> {
        let mut builder = SelectBuilder::new(length, positions)?;
        builder.advance(usize::MAX)?;
        let work = builder.work();
        Ok((builder.finish()?, work))
    }

    #[cfg(test)]
    pub(crate) fn new_reference(length: usize, positions: &[usize]) -> Result<Self, SelectError> {
        if positions.last().is_some_and(|&p| p >= length)
            || positions.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(SelectError::InvalidPositions);
        }
        let storage = if positions.is_empty() {
            Storage::Empty
        } else if positions[0] == 0 && positions.last().copied() == Some(positions.len() - 1) {
            Storage::Identity
        } else if length <= 64 {
            Storage::Word(positions.iter().fold(0u64, |bits, &p| bits | (1 << p)))
        } else {
            Storage::Directory(Box::new(Directory::new(length, positions)?))
        };
        Ok(Self { length, ones: positions.len(), storage })
    }

    pub fn len(&self) -> usize { self.length }
    pub fn is_empty(&self) -> bool { self.length == 0 }
    pub fn ones(&self) -> usize { self.ones }

    pub fn kind(&self) -> SelectKind {
        match self.storage {
            Storage::Empty => SelectKind::Empty,
            Storage::Identity => SelectKind::Identity,
            Storage::Word(_) => SelectKind::Word,
            Storage::Directory(_) => SelectKind::Directory,
        }
    }

    pub fn layout(&self) -> SelectLayout {
        match &self.storage {
            Storage::Directory(directory) => directory.layout,
            _ => SelectLayout::default(),
        }
    }

    pub fn select(&self, rank: usize) -> Option<usize> {
        if rank >= self.ones { return None; }
        Some(match &self.storage {
            Storage::Empty => unreachable!("no valid rank for an empty index"),
            Storage::Identity => rank,
            Storage::Word(word) => select_word(*word, rank),
            Storage::Directory(directory) => directory.select(rank),
        })
    }

    pub fn bit(&self, position: usize) -> Option<bool> {
        if position >= self.length { return None; }
        Some(match &self.storage {
            Storage::Empty => false,
            Storage::Identity => position < self.ones,
            Storage::Word(word) => (word >> position) & 1 != 0,
            Storage::Directory(directory) => directory.raw.get(position),
        })
    }

    pub fn rank_before(&self, end: usize) -> Option<usize> {
        if end > self.length { return None; }
        Some(match &self.storage {
            Storage::Empty => 0,
            Storage::Identity => end.min(self.ones),
            Storage::Word(word) => (word & mask(end as u32)).count_ones() as usize,
            Storage::Directory(directory) => directory.raw.rank_before(end),
        })
    }

    pub fn payload_bits(&self) -> usize {
        match &self.storage {
            Storage::Empty | Storage::Identity => 0,
            Storage::Word(_) => self.length,
            Storage::Directory(directory) => directory.payload_bits(),
        }
    }

    /// Retained heap bytes, including the directory box but excluding this header.
    pub fn allocated_heap_bytes(&self) -> usize {
        match &self.storage {
            Storage::Directory(directory) => directory.heap_bytes(),
            _ => 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct DirectoryPlan {
    layout: SelectLayout,
    slots_per_super: usize,
    long_span: usize,
    height: u32,
    offset_width: u32,
}

impl DirectoryPlan {
    fn new(length: usize, ones: usize) -> Result<Self, SelectError> {
        let height = usize::BITS - length.leading_zeros();
        let super_ones = (height as usize).checked_pow(2).ok_or(SelectError::SizeOverflow)?;
        let log_height = usize::BITS - (height as usize).leading_zeros();
        let sub_ones = (height / log_height).max(1) as usize;
        let short_window = (height / 2).max(1) as usize;
        let long_span = super_ones.checked_mul(super_ones).ok_or(SelectError::SizeOverflow)?;
        let superblocks = ones.div_ceil(super_ones);
        let slots_per_super = super_ones.div_ceil(sub_ones);
        let subblock_slots = superblocks.checked_mul(slots_per_super).ok_or(SelectError::SizeOverflow)?;
        let offset_width = usize::BITS - (length.min(long_span) - 1).leading_zeros();
        Ok(Self { layout: SelectLayout { superblocks, subblock_slots, superblock_ones: super_ones,
            subblock_ones: sub_ones, short_window, ..Default::default() }, slots_per_super,
            long_span, height, offset_width })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectBuildStage {
    Validate,
    Plan,
    Reserve,
    Zero,
    RawMarks,
    DirectoryRows,
    ExplicitPositions,
    Prefix,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SelectBuildWork {
    pub steps: usize,
    pub positions_checked: usize,
    pub planned_superblocks: usize,
    pub planned_subblocks: usize,
    pub reservation_steps: usize,
    pub allocations: usize,
    pub zero_steps: usize,
    pub zeroed_words: usize,
    pub raw_marks: usize,
    pub directory_rows: usize,
    pub explicit_positions: usize,
    pub packed_fields: usize,
    pub flag_marks: usize,
    pub prefix_entries: usize,
    pub prefix_word_reads: usize,
}

#[derive(Clone, Copy, Debug)]
enum SelectPhase {
    Validate(usize),
    PlanSuper(usize),
    PlanSub { block: usize, first: usize },
    Reserve(usize),
    Zero(usize),
    RawMarks(usize),
    FillSuper(usize),
    FillSub { block: usize, first: usize },
    CopySuper { block: usize, offset: usize },
    CopySub { block: usize, first: usize, offset: usize },
    Prefix(usize),
    Complete,
    Failed(SelectError),
}

impl SelectPhase {
    fn stage(self) -> SelectBuildStage {
        match self {
            Self::Validate(_) => SelectBuildStage::Validate,
            Self::PlanSuper(_) | Self::PlanSub { .. } => SelectBuildStage::Plan,
            Self::Reserve(_) => SelectBuildStage::Reserve,
            Self::Zero(_) => SelectBuildStage::Zero,
            Self::RawMarks(_) => SelectBuildStage::RawMarks,
            Self::FillSuper(_) | Self::FillSub { .. } => SelectBuildStage::DirectoryRows,
            Self::CopySuper { .. } | Self::CopySub { .. } => SelectBuildStage::ExplicitPositions,
            Self::Prefix(_) => SelectBuildStage::Prefix,
            Self::Complete => SelectBuildStage::Complete,
            Self::Failed(_) => SelectBuildStage::Failed,
        }
    }
}

/// Bounded actual work for the existing static select representation.
/// Prepared input storage is charged separately. Each nonempty reservation uses
/// the explicit allocator premise; no whole-vector zeroing or row copy is hidden.
#[derive(Debug)]
pub struct SelectBuilder {
    length: usize,
    positions: Vec<usize>,
    word: u64,
    plan: Option<DirectoryPlan>,
    directory: Option<Directory>,
    result: Option<SelectIndex>,
    phase: SelectPhase,
    super_row: usize,
    sub_row: usize,
    work: SelectBuildWork,
}

impl SelectBuilder {
    pub fn new(length: usize, positions: Vec<usize>) -> Result<Self, SelectError> {
        if positions.len() > length { return Err(SelectError::InvalidPositions); }
        Ok(Self { length, positions, word: 0, plan: None, directory: None, result: None,
            phase: SelectPhase::Validate(0), super_row: 0, sub_row: 0, work: SelectBuildWork::default() })
    }

    pub fn work(&self) -> SelectBuildWork { self.work }
    pub fn stage(&self) -> SelectBuildStage { self.phase.stage() }
    pub fn is_complete(&self) -> bool { matches!(self.phase, SelectPhase::Complete) }
    pub fn allocated_heap_bytes(&self) -> usize {
        self.positions.capacity() * std::mem::size_of::<usize>()
            + self.directory.as_ref().map_or(0, |d| d.heap_bytes() - std::mem::size_of::<Directory>())
            + self.result.as_ref().map_or(0, SelectIndex::allocated_heap_bytes)
    }

    fn complete(&mut self, storage: Storage) {
        self.result = Some(SelectIndex { length: self.length, ones: self.positions.len(), storage });
        self.phase = SelectPhase::Complete;
    }

    fn super_bounds(&self, block: usize) -> (usize, usize) {
        let size = self.plan.unwrap().layout.superblock_ones;
        let first = block * size;
        (first, first + size.min(self.positions.len() - first))
    }

    fn sub_end(&self, block: usize, first: usize) -> usize {
        let (_, end) = self.super_bounds(block);
        first + self.plan.unwrap().layout.subblock_ones.min(end - first)
    }

    fn plan_next_super(&mut self, next: usize) -> Result<(), SelectError> {
        let plan = self.plan.unwrap();
        if next == plan.layout.superblocks {
            self.directory = Some(Directory::unallocated(self.length, &plan)?);
            self.phase = SelectPhase::Reserve(0);
        } else { self.phase = SelectPhase::PlanSuper(next); }
        Ok(())
    }

    fn fill_next_super(&mut self, next: usize) {
        let plan = self.plan.unwrap();
        if next == plan.layout.superblocks {
            assert_eq!((self.super_row, self.sub_row), (plan.layout.long_superblocks, plan.layout.long_subblocks));
            self.phase = SelectPhase::Prefix(0);
        } else { self.phase = SelectPhase::FillSuper(next); }
    }

    fn fill_next_sub(&mut self, block: usize, next: usize) {
        if next == self.super_bounds(block).1 { self.fill_next_super(block + 1); }
        else { self.phase = SelectPhase::FillSub { block, first: next }; }
    }

    fn step(&mut self) -> Result<(), SelectError> {
        match self.phase {
            SelectPhase::Validate(index) => {
                if self.positions.is_empty() { self.complete(Storage::Empty); return Ok(()); }
                let position = self.positions[index];
                self.work.positions_checked += 1;
                if position >= self.length || (index > 0 && self.positions[index - 1] >= position) {
                    return Err(SelectError::InvalidPositions);
                }
                if self.length <= 64 {
                    self.word |= 1u64 << position;
                    self.work.raw_marks += 1;
                }
                if index + 1 < self.positions.len() { self.phase = SelectPhase::Validate(index + 1); }
                else if self.positions[0] == 0 && position == self.positions.len() - 1 { self.complete(Storage::Identity); }
                else if self.length <= 64 { self.complete(Storage::Word(self.word)); }
                else {
                    self.plan = Some(DirectoryPlan::new(self.length, self.positions.len())?);
                    self.phase = SelectPhase::PlanSuper(0);
                }
            }
            SelectPhase::PlanSuper(block) => {
                let (first, end) = self.super_bounds(block);
                self.work.planned_superblocks += 1;
                if self.positions[end - 1] - self.positions[first] + 1 > self.plan.unwrap().long_span {
                    self.plan.as_mut().unwrap().layout.long_superblocks += 1;
                    self.plan_next_super(block + 1)?;
                } else { self.phase = SelectPhase::PlanSub { block, first }; }
            }
            SelectPhase::PlanSub { block, first } => {
                let end = self.sub_end(block, first);
                self.work.planned_subblocks += 1;
                if self.positions[end - 1] - self.positions[first] + 1 > self.plan.unwrap().layout.short_window {
                    self.plan.as_mut().unwrap().layout.long_subblocks += 1;
                }
                if end == self.super_bounds(block).1 { self.plan_next_super(block + 1)?; }
                else { self.phase = SelectPhase::PlanSub { block, first: end }; }
            }
            SelectPhase::Reserve(index) => {
                self.work.reservation_steps += 1;
                self.work.allocations += usize::from(self.directory.as_mut().unwrap().reserve_one(index));
                self.phase = if index == 9 { SelectPhase::Zero(0) } else { SelectPhase::Reserve(index + 1) };
            }
            SelectPhase::Zero(index) => {
                self.work.zero_steps += 1;
                let buffer = self.directory.as_mut().unwrap().buffer_mut(index);
                let words = buffer.len.div_ceil(64);
                if buffer.words.len() < words {
                    assert!(buffer.words.len() < buffer.words.capacity());
                    buffer.words.push(0);
                    self.work.zeroed_words += 1;
                }
                if buffer.words.len() == words {
                    self.phase = if index == 6 { SelectPhase::RawMarks(0) } else { SelectPhase::Zero(index + 1) };
                }
            }
            SelectPhase::RawMarks(index) => {
                self.directory.as_mut().unwrap().raw.set(self.positions[index]);
                self.work.raw_marks += 1;
                self.phase = if index + 1 == self.positions.len() { SelectPhase::FillSuper(0) }
                    else { SelectPhase::RawMarks(index + 1) };
            }
            SelectPhase::FillSuper(block) => {
                let (first, end) = self.super_bounds(block);
                let base = self.positions[first];
                let directory = self.directory.as_mut().unwrap();
                directory.bases.set(block, base);
                self.work.directory_rows += 1;
                self.work.packed_fields += 1;
                if self.positions[end - 1] - base + 1 > self.plan.unwrap().long_span {
                    directory.super_flags.set(block);
                    self.work.flag_marks += 1;
                    self.phase = SelectPhase::CopySuper { block, offset: 0 };
                } else { self.phase = SelectPhase::FillSub { block, first }; }
            }
            SelectPhase::FillSub { block, first } => {
                let (super_first, _) = self.super_bounds(block);
                let end = self.sub_end(block, first);
                let plan = self.plan.unwrap();
                let slot = block * plan.slots_per_super + (first - super_first) / plan.layout.subblock_ones;
                let directory = self.directory.as_mut().unwrap();
                directory.sub_bases.set(slot, self.positions[first] - self.positions[super_first]);
                self.work.directory_rows += 1;
                self.work.packed_fields += 1;
                if self.positions[end - 1] - self.positions[first] + 1 > plan.layout.short_window {
                    directory.sub_flags.set(slot);
                    self.work.flag_marks += 1;
                    self.phase = SelectPhase::CopySub { block, first, offset: 0 };
                } else { self.fill_next_sub(block, end); }
            }
            SelectPhase::CopySuper { block, offset } => {
                let (first, end) = self.super_bounds(block);
                let row = self.super_row * self.plan.unwrap().layout.superblock_ones;
                self.directory.as_mut().unwrap().long_super_positions.set(row + offset, self.positions[first + offset]);
                self.work.explicit_positions += 1;
                self.work.packed_fields += 1;
                if first + offset + 1 == end {
                    self.super_row += 1;
                    self.fill_next_super(block + 1);
                } else { self.phase = SelectPhase::CopySuper { block, offset: offset + 1 }; }
            }
            SelectPhase::CopySub { block, first, offset } => {
                let (super_first, _) = self.super_bounds(block);
                let end = self.sub_end(block, first);
                let row = self.sub_row * self.plan.unwrap().layout.subblock_ones;
                self.directory.as_mut().unwrap().long_sub_positions.set(row + offset,
                    self.positions[first + offset] - self.positions[super_first]);
                self.work.explicit_positions += 1;
                self.work.packed_fields += 1;
                if first + offset + 1 == end {
                    self.sub_row += 1;
                    self.fill_next_sub(block, end);
                } else { self.phase = SelectPhase::CopySub { block, first, offset: offset + 1 }; }
            }
            SelectPhase::Prefix(index) => {
                let flags = self.directory.as_mut().unwrap().flags_mut(index);
                assert!(flags.prefix.len() < flags.prefix.capacity());
                let value = if let Some(&last) = flags.prefix.last() {
                    self.work.prefix_word_reads += 1;
                    last + flags.bits.words[flags.prefix.len() - 1].count_ones() as usize
                } else { 0 };
                flags.prefix.push(value);
                self.work.prefix_entries += 1;
                if flags.prefix.len() == flags.bits.words.len() + 1 {
                    if index == 2 {
                        let directory = self.directory.take().unwrap();
                        self.work.allocations += 1;
                        self.complete(Storage::Directory(Box::new(directory)));
                    } else { self.phase = SelectPhase::Prefix(index + 1); }
                }
            }
            SelectPhase::Complete => unreachable!("completed select builder is not stepped"),
            SelectPhase::Failed(error) => return Err(error),
        }
        Ok(())
    }

    pub fn advance(&mut self, budget: usize) -> Result<usize, SelectError> {
        if let SelectPhase::Failed(error) = self.phase { return Err(error); }
        let mut consumed = 0;
        while consumed < budget && !self.is_complete() {
            let Some(next) = self.work.steps.checked_add(1) else {
                self.phase = SelectPhase::Failed(SelectError::SizeOverflow);
                return Err(SelectError::SizeOverflow);
            };
            self.work.steps = next;
            if let Err(error) = self.step() {
                self.phase = SelectPhase::Failed(error);
                return Err(error);
            }
            consumed += 1;
        }
        Ok(consumed)
    }

    pub fn finish(self) -> Result<SelectIndex, SelectError> {
        match self.phase {
            SelectPhase::Complete => Ok(self.result.expect("completed index")),
            SelectPhase::Failed(error) => Err(error),
            _ => Err(SelectError::IncompleteBuild),
        }
    }
}
