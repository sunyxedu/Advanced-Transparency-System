use crate::bits::{BitBuffer, WordStorage, mask};
use crate::arena::{WordArena, WordArenaWork};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BuildError {
    InvalidLength,
    InvalidAlphabet,
    SymbolOutOfRange,
    UnbalancedFrequency,
    SizeOverflow,
    BuildPending,
    NoPendingBuild,
    IncompleteBuild,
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
    pending: Option<RankAppendState>,
}

impl RankPlane {
    pub fn new(layout: RankLayout) -> Self {
        Self { layout, data: BitBuffer::default(), intervals: 0, pending: None }
    }

    pub fn layout(&self) -> &RankLayout { &self.layout }
    pub fn intervals(&self) -> usize { self.intervals }
    pub fn payload_bits(&self) -> usize { self.intervals * self.layout.slot_bits }
    pub fn allocated_heap_bytes(&self) -> usize {
        self.data.words.allocated_heap_bytes() + self.pending_workspace_bytes()
    }
    pub fn arena_work(&self) -> WordArenaWork { self.data.words.work() }
    pub fn initialized_words(&self) -> usize { self.data.words.len() }

    pub fn pending_workspace_bytes(&self) -> usize {
        self.pending.as_ref().map_or(0, |state| state.symbols.capacity() * 8
            + (state.global.capacity() + state.local.capacity()) * std::mem::size_of::<usize>())
    }
    pub fn pending_work(&self) -> Option<RankAppendWork> { self.pending.as_ref().map(|state| state.work) }
    pub fn pending_stage(&self) -> Option<RankAppendStage> { self.pending.as_ref().map(|state| state.phase.stage()) }
    pub fn pending_is_complete(&self) -> bool { self.pending_stage() == Some(RankAppendStage::Complete) }

    pub fn query(&self, interval: usize, position: usize) -> Option<(u64, usize)> {
        if interval >= self.intervals || position >= self.layout.len {
            return None;
        }
        Some(self.layout.query(&self.data, interval * self.layout.slot_bits, position))
    }

    pub fn push(&mut self, symbols: &[u64]) -> Result<BuildStats, BuildError> {
        if self.pending.is_some() { return Err(BuildError::BuildPending); }
        if symbols.len() != self.layout.len { return Err(BuildError::InvalidLength); }
        self.push_owned(symbols.to_vec()).map(|work| work.stats)
    }

    /// Synchronous driver of the same resumable body; ownership avoids an input copy.
    pub fn push_owned(&mut self, symbols: Vec<u64>) -> Result<RankAppendWork, BuildError> {
        self.begin_push(symbols)?;
        if let Err(error) = self.advance_push(usize::MAX) {
            self.abort_push();
            return Err(error);
        }
        self.finish_push()
    }

    /// Reserves counter capacity but initializes counters in later body steps.
    /// Input construction and allocator latency are outside the body-step count.
    pub fn begin_push(&mut self, symbols: Vec<u64>) -> Result<(), BuildError> {
        if self.pending.is_some() { return Err(BuildError::BuildPending); }
        if symbols.len() != self.layout.len { return Err(BuildError::InvalidLength); }
        self.intervals.checked_add(1).ok_or(BuildError::SizeOverflow)?;
        let end_bits = self.data.len.checked_add(self.layout.slot_bits).ok_or(BuildError::SizeOverflow)?;
        let global_capacity = if self.layout.kind == RankKind::Constant { 0 } else { self.layout.alphabet };
        let local_capacity = if matches!(self.layout.kind, RankKind::LocalRanks | RankKind::TwoLevel) {
            self.layout.alphabet
        } else { 0 };
        let global = Vec::with_capacity(global_capacity);
        let local = Vec::with_capacity(local_capacity);
        let mut work = RankAppendWork::default();
        work.stats.scratch_words = global.capacity() + local.capacity();
        self.pending = Some(RankAppendState { symbols, global, local, base: self.data.len, end_bits,
            global_cell: 0, minor_cell: 0, work,
            phase: if self.layout.kind == RankKind::Constant { RankPhase::Validate(0) }
                else { RankPhase::Initialize(0) } });
        Ok(())
    }

    /// Executes at most `budget` bounded body steps. Published queries remain usable.
    pub fn advance_push(&mut self, budget: usize) -> Result<usize, BuildError> {
        let Self { layout, data, pending, .. } = self;
        let state = pending.as_mut().ok_or(BuildError::NoPendingBuild)?;
        if let RankPhase::Failed(error) = state.phase { return Err(error); }
        let mut consumed = 0;
        while consumed < budget && state.phase.stage() != RankAppendStage::Complete {
            let Some(next) = state.work.steps.checked_add(1) else {
                state.phase = RankPhase::Failed(BuildError::SizeOverflow);
                return Err(BuildError::SizeOverflow);
            };
            state.work.steps = next;
            if let Err(error) = state.step(layout, data) {
                state.phase = RankPhase::Failed(error);
                return Err(error);
            }
            consumed += 1;
        }
        Ok(consumed)
    }

    /// Publishes only a completed slot; dropping its temporary arrays is explicit.
    pub fn finish_push(&mut self) -> Result<RankAppendWork, BuildError> {
        match self.pending.as_ref().ok_or(BuildError::NoPendingBuild)?.phase {
            RankPhase::Complete => {},
            RankPhase::Failed(error) => return Err(error),
            _ => return Err(BuildError::IncompleteBuild),
        }
        let state = self.pending.take().expect("completed pending slot");
        assert_eq!(self.data.len, state.end_bits);
        self.intervals += 1;
        Ok(state.work)
    }

    /// Restores the published bit length. Allocated word capacity is retained and
    /// charged; every field is overwritten before a replacement slot is published.
    pub fn abort_push(&mut self) -> Option<RankAppendWork> {
        let state = self.pending.take()?;
        self.data.len = state.base;
        Some(state.work)
    }

    #[cfg(test)]
    pub(crate) fn push_reference(&mut self, symbols: &[u64]) -> Result<BuildStats, BuildError> {
        if self.pending.is_some() { return Err(BuildError::BuildPending); }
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RankAppendStage {
    Initialize,
    Validate,
    Frequencies,
    ZeroOutput,
    Symbols,
    GlobalRow,
    MinorRow,
    Complete,
    Failed,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RankAppendWork {
    pub steps: usize,
    pub initialized_counters: usize,
    pub frequencies_checked: usize,
    pub zeroed_words: usize,
    pub histogram_boundaries: usize,
    pub stats: BuildStats,
}

#[derive(Clone, Copy, Debug)]
enum RankPhase {
    Initialize(usize),
    Validate(usize),
    Frequencies(usize),
    ZeroOutput,
    Position(usize),
    GlobalRow { position: usize, counter: usize },
    MinorRow { position: usize, counter: usize },
    WriteSymbol(usize),
    Complete,
    Failed(BuildError),
}

impl RankPhase {
    fn stage(self) -> RankAppendStage {
        match self {
            Self::Initialize(_) => RankAppendStage::Initialize,
            Self::Validate(_) => RankAppendStage::Validate,
            Self::Frequencies(_) => RankAppendStage::Frequencies,
            Self::ZeroOutput => RankAppendStage::ZeroOutput,
            Self::Position(_) | Self::WriteSymbol(_) => RankAppendStage::Symbols,
            Self::GlobalRow { .. } => RankAppendStage::GlobalRow,
            Self::MinorRow { .. } => RankAppendStage::MinorRow,
            Self::Complete => RankAppendStage::Complete,
            Self::Failed(_) => RankAppendStage::Failed,
        }
    }
}

#[derive(Debug)]
struct RankAppendState {
    symbols: Vec<u64>,
    global: Vec<usize>,
    local: Vec<usize>,
    base: usize,
    end_bits: usize,
    global_cell: usize,
    minor_cell: usize,
    phase: RankPhase,
    work: RankAppendWork,
}

impl Clone for RankAppendState {
    fn clone(&self) -> Self {
        fn copy_reserved(values: &Vec<usize>) -> Vec<usize> {
            let mut copy = Vec::with_capacity(values.capacity());
            copy.extend_from_slice(values);
            copy
        }
        Self { symbols: self.symbols.clone(), global: copy_reserved(&self.global), local: copy_reserved(&self.local),
            base: self.base, end_bits: self.end_bits, global_cell: self.global_cell, minor_cell: self.minor_cell,
            phase: self.phase, work: self.work }
    }
}

impl RankAppendState {
    fn write_symbol(&mut self, layout: &RankLayout, data: &mut BitBuffer<WordArena>, position: usize) {
        let symbol = self.symbols[position] as usize;
        layout.symbols.write(data, self.base, position, symbol);
        self.work.stats.packed_fields_written += 1;
        if layout.kind == RankKind::LocalRanks {
            layout.local.write(data, self.base, position, self.local[symbol]);
            self.work.stats.packed_fields_written += 1;
        }
        self.global[symbol] += 1;
        if !self.local.is_empty() { self.local[symbol] += 1; }
        self.work.stats.symbol_visits += 1;
        if position + 1 == layout.len {
            assert_eq!((self.global_cell, self.minor_cell), (layout.global.len, layout.minor.len));
            self.phase = RankPhase::Complete;
        } else { self.phase = RankPhase::Position(position + 1); }
    }

    fn step(&mut self, layout: &RankLayout, data: &mut BitBuffer<WordArena>) -> Result<(), BuildError> {
        match self.phase {
            RankPhase::Initialize(counter) => {
                assert!(self.global.len() < self.global.capacity());
                self.global.push(0);
                self.work.initialized_counters += 1;
                if matches!(layout.kind, RankKind::LocalRanks | RankKind::TwoLevel) {
                    assert!(self.local.len() < self.local.capacity());
                    self.local.push(0);
                    self.work.initialized_counters += 1;
                }
                self.phase = if counter + 1 == layout.alphabet { RankPhase::Validate(0) }
                    else { RankPhase::Initialize(counter + 1) };
            }
            RankPhase::Validate(position) => {
                let symbol = self.symbols[position];
                self.work.stats.symbol_visits += 1;
                if symbol >= layout.alphabet as u64 { return Err(BuildError::SymbolOutOfRange); }
                if layout.kind != RankKind::Constant { self.global[symbol as usize] += 1; }
                self.phase = if position + 1 != layout.len { RankPhase::Validate(position + 1) }
                    else if layout.kind == RankKind::Constant { RankPhase::Complete }
                    else { RankPhase::Frequencies(0) };
            }
            RankPhase::Frequencies(counter) => {
                self.work.frequencies_checked += 1;
                if self.global[counter] != layout.frequency { return Err(BuildError::UnbalancedFrequency); }
                self.global[counter] = 0;
                self.work.stats.counter_reset_cells += 1;
                self.phase = if counter + 1 == layout.alphabet { RankPhase::ZeroOutput }
                    else { RankPhase::Frequencies(counter + 1) };
            }
            RankPhase::ZeroOutput => {
                let target = self.end_bits.div_ceil(64);
                if data.words.len() < target {
                    data.words.push(0);
                    self.work.zeroed_words += 1;
                }
                if data.words.len() >= target {
                    data.len = self.end_bits;
                    self.phase = RankPhase::Position(0);
                }
            }
            RankPhase::Position(position) => {
                let global_boundary = position != 0 && match layout.kind {
                    RankKind::WordHistograms => position % layout.chunk == 0,
                    RankKind::LocalRanks | RankKind::TwoLevel => position % layout.superblock == 0,
                    RankKind::Constant => unreachable!(),
                };
                if global_boundary {
                    self.work.histogram_boundaries += 1;
                    self.phase = RankPhase::GlobalRow { position, counter: 0 };
                } else if layout.kind == RankKind::TwoLevel && position != 0 && position % layout.chunk == 0 {
                    self.work.histogram_boundaries += 1;
                    self.phase = RankPhase::MinorRow { position, counter: 0 };
                } else { self.write_symbol(layout, data, position); }
            }
            RankPhase::GlobalRow { position, counter } => {
                layout.global.write(data, self.base, self.global_cell, self.global[counter]);
                self.global_cell += 1;
                self.work.stats.histogram_cells_written += 1;
                self.work.stats.packed_fields_written += 1;
                if !self.local.is_empty() {
                    self.local[counter] = 0;
                    self.work.stats.counter_reset_cells += 1;
                }
                self.phase = if counter + 1 == layout.alphabet { RankPhase::WriteSymbol(position) }
                    else { RankPhase::GlobalRow { position, counter: counter + 1 } };
            }
            RankPhase::MinorRow { position, counter } => {
                layout.minor.write(data, self.base, self.minor_cell, self.local[counter]);
                self.minor_cell += 1;
                self.work.stats.histogram_cells_written += 1;
                self.work.stats.packed_fields_written += 1;
                self.phase = if counter + 1 == layout.alphabet { RankPhase::WriteSymbol(position) }
                    else { RankPhase::MinorRow { position, counter: counter + 1 } };
            }
            RankPhase::WriteSymbol(position) => self.write_symbol(layout, data, position),
            RankPhase::Complete => unreachable!("completed rank slot is not stepped"),
            RankPhase::Failed(error) => return Err(error),
        }
        Ok(())
    }
}
