use crate::bits::{BitBuffer, mask};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectError {
    InvalidPositions,
    SizeOverflow,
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
    fn new(count: usize) -> Result<Self, SelectError> {
        let mut bits = BitBuffer::default();
        bits.extend_zeroed(count).ok_or(SelectError::SizeOverflow)?;
        Ok(Self { bits, prefix: Vec::new() })
    }

    fn set(&mut self, index: usize) { self.bits.write(index, 1, 1); }
    fn get(&self, index: usize) -> bool { self.bits.read(index, 1) != 0 }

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

/// Static 64-bit select component. Construction and allocation are synchronous.
/// `select(j)` returns the position of the zero-based j-th one.
#[derive(Clone, Debug)]
pub struct SelectIndex {
    length: usize,
    ones: usize,
    storage: Storage,
}

impl SelectIndex {
    pub fn new(length: usize, positions: &[usize]) -> Result<Self, SelectError> {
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
