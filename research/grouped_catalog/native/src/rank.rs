use crate::bits::{BitBuffer, WordStorage, mask};
use crate::arena::{WordArena, WordArenaWork};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildError {
    InvalidLength,
    InvalidAlphabet,
    SymbolOutOfRange,
    UnbalancedFrequency,
    SizeOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RankKind {
    Constant,
    WordHistograms,
    LocalRanks,
    TwoLevel,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BuildStats {
    pub symbol_visits: usize,
    pub histogram_cells_written: usize,
    pub counter_reset_cells: usize,
    pub scratch_words: usize,
    pub packed_fields_written: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct Fields {
    offset: usize,
    len: usize,
    width: u32,
}

impl Fields {
    fn allocate(end: &mut usize, len: usize, width: u32) -> Result<Self, BuildError> {
        let offset = *end;
        *end = len.checked_mul(width as usize)
            .and_then(|bits| offset.checked_add(bits)).ok_or(BuildError::SizeOverflow)?;
        Ok(Self { offset, len, width })
    }

    fn read<W: WordStorage>(self, buffer: &BitBuffer<W>, base: usize, index: usize) -> u64 {
        assert!(index < self.len);
        buffer.read(base + self.offset + index * self.width as usize, self.width)
    }

    fn write<W: WordStorage>(self, buffer: &mut BitBuffer<W>, base: usize, index: usize, value: usize) {
        assert!(index < self.len);
        buffer.write(base + self.offset + index * self.width as usize, self.width, value as u64);
    }
}

fn width_for(value: usize) -> u32 {
    usize::BITS - value.leading_zeros()
}

#[derive(Clone, Debug)]
pub struct RankLayout {
    len: usize,
    alphabet_bits: u32,
    alphabet: usize,
    frequency: usize,
    kind: RankKind,
    chunk: usize,
    superblock: usize,
    lane_low: u64,
    lane_high: u64,
    symbols: Fields,
    global: Fields,
    local: Fields,
    minor: Fields,
    slot_bits: usize,
}

impl RankLayout {
    pub fn new(len: usize, alphabet_bits: u32) -> Result<Self, BuildError> {
        if !len.is_power_of_two() {
            return Err(BuildError::InvalidLength);
        }
        let height = len.trailing_zeros();
        if alphabet_bits > height || alphabet_bits >= usize::BITS {
            return Err(BuildError::InvalidAlphabet);
        }
        let kind = if alphabet_bits == 0 {
            RankKind::Constant
        } else if alphabet_bits == height {
            RankKind::LocalRanks
        } else if alphabet_bits <= 2 {
            RankKind::WordHistograms
        } else if 2 * alphabet_bits >= width_for((height - 1) as usize) {
            RankKind::LocalRanks
        } else {
            RankKind::TwoLevel
        };
        Self::with_kind(len, alphabet_bits, kind, None)
    }

    pub(crate) fn with_kind(
        len: usize, alphabet_bits: u32, kind: RankKind, chunk_override: Option<usize>,
    ) -> Result<Self, BuildError> {
        if !len.is_power_of_two() {
            return Err(BuildError::InvalidLength);
        }
        let height = len.trailing_zeros();
        if alphabet_bits > height || alphabet_bits >= usize::BITS {
            return Err(BuildError::InvalidAlphabet);
        }
        if alphabet_bits == 0 && kind != RankKind::Constant {
            return Err(BuildError::InvalidAlphabet);
        }
        if alphabet_bits != 0 && kind == RankKind::Constant {
            return Err(BuildError::InvalidAlphabet);
        }
        if chunk_override == Some(0) {
            return Err(BuildError::InvalidAlphabet);
        }
        let alphabet = 1usize << alphabet_bits;
        let frequency = len / alphabet;
        let mut end = 0;
        let mut result = Self {
            len, alphabet_bits, alphabet, frequency, kind, chunk: 0, superblock: 0,
            lane_low: 0, lane_high: 0, symbols: Fields::default(),
            global: Fields::default(), local: Fields::default(), minor: Fields::default(),
            slot_bits: 0,
        };
        if kind == RankKind::Constant {
            return Ok(result);
        }
        let global_width = width_for(frequency);
        let global_rows;
        let mut minor_rows = 0;
        let symbol_width;
        match kind {
            RankKind::WordHistograms => {
                symbol_width = alphabet_bits + 1;
                result.chunk = chunk_override.unwrap_or(64 / symbol_width as usize);
                global_rows = (len - 1) / result.chunk;
            }
            RankKind::LocalRanks => {
                symbol_width = alphabet_bits;
                result.superblock = alphabet.checked_mul(height as usize).unwrap_or(len).min(len);
                global_rows = (len - 1) / result.superblock;
            }
            RankKind::TwoLevel => {
                symbol_width = alphabet_bits + 1;
                result.chunk = chunk_override.unwrap_or((height as usize / (4 * symbol_width as usize)).max(1));
                let target = alphabet.checked_mul(height as usize).unwrap_or(len).min(len);
                result.superblock = target.div_ceil(result.chunk)
                    .checked_mul(result.chunk).ok_or(BuildError::SizeOverflow)?;
                global_rows = (len - 1) / result.superblock;
                minor_rows = (len - 1) / result.chunk - global_rows;
            }
            RankKind::Constant => unreachable!(),
        }
        if matches!(kind, RankKind::WordHistograms | RankKind::TwoLevel) {
            let occupied = result.chunk.checked_mul(symbol_width as usize)
                .ok_or(BuildError::SizeOverflow)?;
            if occupied == 0 || occupied > 64 {
                return Err(BuildError::InvalidAlphabet);
            }
            let numerator = (1u128 << occupied) - 1;
            let denominator = (1u128 << symbol_width) - 1;
            result.lane_low = (numerator / denominator) as u64;
            result.lane_high = result.lane_low << alphabet_bits;
        }
        result.symbols = Fields::allocate(&mut end, len, symbol_width)?;
        result.global = Fields::allocate(&mut end,
            global_rows.checked_mul(alphabet).ok_or(BuildError::SizeOverflow)?, global_width)?;
        if kind == RankKind::LocalRanks {
            let local_width = width_for(frequency.min(result.superblock) - 1);
            result.local = Fields::allocate(&mut end, len, local_width)?;
        }
        if kind == RankKind::TwoLevel {
            result.minor = Fields::allocate(&mut end,
                minor_rows.checked_mul(alphabet).ok_or(BuildError::SizeOverflow)?,
                width_for(frequency.min(result.superblock)))?;
        }
        result.slot_bits = end;
        Ok(result)
    }

    pub fn len(&self) -> usize { self.len }
    pub fn is_empty(&self) -> bool { false }
    pub fn alphabet_bits(&self) -> u32 { self.alphabet_bits }
    pub fn slot_bits(&self) -> usize { self.slot_bits }
    pub fn kind(&self) -> RankKind { self.kind }

    fn chunk_rank<W: WordStorage>(&self, buffer: &BitBuffer<W>, base: usize, position: usize, symbol: u64) -> usize {
        let first = position / self.chunk * self.chunk;
        let lanes = self.chunk.min(self.len - first);
        let width = self.symbols.width;
        let word = buffer.read(base + self.symbols.offset + first * width as usize,
                               (lanes * width as usize) as u32);
        let different = word ^ (symbol * self.lane_low);
        let matches = !((different | self.lane_high) - self.lane_low) & self.lane_high;
        let before = ((position - first) * width as usize) as u32;
        (matches & mask(before)).count_ones() as usize
    }

    fn query<W: WordStorage>(&self, buffer: &BitBuffer<W>, base: usize, position: usize) -> (u64, usize) {
        if self.kind == RankKind::Constant {
            return (0, position);
        }
        let symbol = self.symbols.read(buffer, base, position) & mask(self.alphabet_bits);
        let c = symbol as usize;
        let rank = match self.kind {
            RankKind::WordHistograms => {
                let chunk = position / self.chunk;
                let before = if chunk == 0 { 0 } else {
                    self.global.read(buffer, base, (chunk - 1) * self.alphabet + c) as usize
                };
                before + self.chunk_rank(buffer, base, position, symbol)
            }
            RankKind::LocalRanks => {
                let block = position / self.superblock;
                let before = if block == 0 { 0 } else {
                    self.global.read(buffer, base, (block - 1) * self.alphabet + c) as usize
                };
                before + self.local.read(buffer, base, position) as usize
            }
            RankKind::TwoLevel => {
                let block = position / self.superblock;
                let chunk = (position % self.superblock) / self.chunk;
                let before = if block == 0 { 0 } else {
                    self.global.read(buffer, base, (block - 1) * self.alphabet + c) as usize
                };
                let minor = if chunk == 0 { 0 } else {
                    let row = block * (self.superblock / self.chunk - 1) + chunk - 1;
                    self.minor.read(buffer, base, row * self.alphabet + c) as usize
                };
                before + minor + self.chunk_rank(buffer, base, position, symbol)
            }
            RankKind::Constant => unreachable!(),
        };
        (symbol, rank)
    }
}

#[derive(Clone, Debug)]
pub struct RankPlane {
    layout: RankLayout,
    data: BitBuffer<WordArena>,
    intervals: usize,
}

impl RankPlane {
    pub fn new(layout: RankLayout) -> Self {
        Self { layout, data: BitBuffer::default(), intervals: 0 }
    }

    pub fn layout(&self) -> &RankLayout { &self.layout }
    pub fn intervals(&self) -> usize { self.intervals }
    pub fn payload_bits(&self) -> usize { self.data.len }
    pub fn allocated_heap_bytes(&self) -> usize { self.data.words.allocated_heap_bytes() }
    pub fn arena_work(&self) -> WordArenaWork { self.data.words.work() }
    pub fn initialized_words(&self) -> usize { self.data.words.len() }

    pub fn query(&self, interval: usize, position: usize) -> Option<(u64, usize)> {
        if interval >= self.intervals || position >= self.layout.len {
            return None;
        }
        Some(self.layout.query(&self.data, interval * self.layout.slot_bits, position))
    }

    pub fn push(&mut self, symbols: &[u64]) -> Result<BuildStats, BuildError> {
        let layout = &self.layout;
        if symbols.len() != layout.len {
            return Err(BuildError::InvalidLength);
        }
        let intervals = self.intervals.checked_add(1).ok_or(BuildError::SizeOverflow)?;
        if layout.kind == RankKind::Constant {
            if symbols.iter().any(|&symbol| symbol != 0) {
                return Err(BuildError::SymbolOutOfRange);
            }
            self.intervals = intervals;
            return Ok(BuildStats { symbol_visits: symbols.len(), ..BuildStats::default() });
        }
        let mut global = vec![0usize; layout.alphabet];
        for &symbol in symbols {
            if symbol >= layout.alphabet as u64 {
                return Err(BuildError::SymbolOutOfRange);
            }
            global[symbol as usize] += 1;
        }
        if global.iter().any(|&count| count != layout.frequency) {
            return Err(BuildError::UnbalancedFrequency);
        }
        global.fill(0);
        let needs_local = matches!(layout.kind, RankKind::LocalRanks | RankKind::TwoLevel);
        let mut local = if needs_local { vec![0usize; layout.alphabet] } else { Vec::new() };
        let mut stats = BuildStats {
            symbol_visits: 2 * symbols.len(),
            counter_reset_cells: layout.alphabet,
            scratch_words: global.capacity() + local.capacity(),
            ..BuildStats::default()
        };
        let base = self.data.extend_zeroed(layout.slot_bits).ok_or(BuildError::SizeOverflow)?;
        let mut global_cell = 0;
        let mut minor_cell = 0;
        for (position, &symbol) in symbols.iter().enumerate() {
            let global_boundary = position != 0 && match layout.kind {
                RankKind::WordHistograms => position % layout.chunk == 0,
                RankKind::LocalRanks | RankKind::TwoLevel => position % layout.superblock == 0,
                RankKind::Constant => false,
            };
            if global_boundary {
                for &count in &global {
                    layout.global.write(&mut self.data, base, global_cell, count);
                    global_cell += 1;
                }
                stats.histogram_cells_written += global.len();
                if needs_local {
                    local.fill(0);
                    stats.counter_reset_cells += local.len();
                }
            } else if layout.kind == RankKind::TwoLevel && position != 0 && position % layout.chunk == 0 {
                for &count in &local {
                    layout.minor.write(&mut self.data, base, minor_cell, count);
                    minor_cell += 1;
                }
                stats.histogram_cells_written += local.len();
            }
            let c = symbol as usize;
            layout.symbols.write(&mut self.data, base, position, c);
            stats.packed_fields_written += 1;
            if layout.kind == RankKind::LocalRanks {
                layout.local.write(&mut self.data, base, position, local[c]);
                stats.packed_fields_written += 1;
            }
            global[c] += 1;
            if needs_local { local[c] += 1; }
        }
        assert_eq!(global_cell, layout.global.len);
        assert_eq!(minor_cell, layout.minor.len);
        stats.packed_fields_written += stats.histogram_cells_written;
        self.intervals = intervals;
        Ok(stats)
    }
}
