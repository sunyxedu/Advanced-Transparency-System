//! Systematic inverse locator for an immutable forward permutation oracle.
//! Cycle shortcuts are an established technique. This prover helper is not
//! an authenticated dictionary, a perfect-hash builder, or a new log profile.
use std::mem::size_of;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InverseIndexError { ZeroStride, SizeOverflow, Allocation, Unavailable, NotPermutation, Failed, Incomplete, Invariant }

#[path = "implicit_inverse_build.rs"]
mod build;
pub use build::{ImplicitInverseBuilder, InverseBuildStage, InverseJobWork};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InverseBuildWork {
    pub forward_evaluations: usize,
    pub cycles: usize,
    pub sampled_cycles: usize,
    pub shortcuts: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InverseQueryWork {
    pub forward_evaluations: usize,
    pub mark_reads: usize,
    pub shortcut_reads: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InverseIndexMemory {
    pub mark_bits: usize,
    pub pointer_bits: usize,
    pub pointer_width: u32,
    pub shortcuts: usize,
    pub rank_entries: usize,
    pub heap_bytes: usize,
    pub header_bytes: usize,
}

#[derive(Clone, Debug)]
pub struct ImplicitInverseIndex {
    length: usize,
    stride: usize,
    width: u32,
    marks: Vec<u64>,
    rank: Vec<usize>,
    pointers: Vec<u64>,
}

fn filled<T: Clone>(length: usize, value: T) -> Result<Vec<T>, InverseIndexError> {
    length.checked_mul(size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize)
        .ok_or(InverseIndexError::SizeOverflow)?;
    let mut result = Vec::new();
    result.try_reserve_exact(length).map_err(|_| InverseIndexError::Allocation)?;
    result.resize(length, value); Ok(result)
}

fn bit(words: &[u64], position: usize) -> bool { (words[position / 64] >> (position % 64)) & 1 != 0 }
fn mark(words: &mut [u64], position: usize) { words[position / 64] |= 1 << (position % 64); }

fn set_field(words: &mut [u64], width: u32, index: usize, value: usize) {
    if width == 0 { return; }
    let start = index * width as usize; let offset = start % 64;
    words[start / 64] |= (value as u64) << offset;
    if offset + width as usize > 64 { words[start / 64 + 1] |= (value as u64) >> (64 - offset); }
}

fn field(words: &[u64], width: u32, index: usize) -> Option<usize> {
    if width == 0 { return Some(0); }
    let start = index.checked_mul(width as usize)?; let offset = start % 64;
    let mut value = *words.get(start / 64)? >> offset;
    if offset + width as usize > 64 { value |= *words.get(start / 64 + 1)? << (64 - offset); }
    usize::try_from(value & (u64::MAX >> (64 - width))).ok()
}

impl ImplicitInverseIndex {
    /// Visits each domain element once and rejects non-permutations. The oracle
    /// must be immutable and available again during queries. O(n) temporary
    /// words are released before returning; no forward-value array is retained.
    pub fn new(length: usize, stride: usize, mut forward: impl FnMut(usize) -> Option<usize>)
        -> Result<(Self, InverseBuildWork), InverseIndexError>
    {
        if stride == 0 { return Err(InverseIndexError::ZeroStride); }
        length.checked_mul(size_of::<usize>()).filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(InverseIndexError::SizeOverflow)?;
        let width = usize::BITS - length.saturating_sub(1).leading_zeros();
        let words = length.div_ceil(64);
        let mut seen = filled(words, 0u64)?;
        let mut marks = filled(words, 0u64)?;
        let mut back = filled(length, length)?;
        let mut cycle = Vec::new();
        cycle.try_reserve_exact(length).map_err(|_| InverseIndexError::Allocation)?;
        let mut work = InverseBuildWork::default();
        for start in 0..length {
            if bit(&seen, start) { continue; }
            cycle.clear(); let mut at = start;
            while !bit(&seen, at) {
                mark(&mut seen, at); cycle.push(at); work.forward_evaluations += 1;
                at = forward(at).ok_or(InverseIndexError::Unavailable)?;
                if at >= length { return Err(InverseIndexError::NotPermutation); }
            }
            if at != start { return Err(InverseIndexError::NotPermutation); }
            work.cycles += 1;
            if cycle.len() < stride { continue; }
            work.sampled_cycles += 1;
            let mut previous = cycle[((cycle.len() - 1) / stride) * stride];
            for offset in (0..cycle.len()).step_by(stride) {
                let vertex = cycle[offset];
                mark(&mut marks, vertex); back[vertex] = previous;
                previous = vertex; work.shortcuts += 1;
            }
        }
        let bits = work.shortcuts.checked_mul(width as usize).ok_or(InverseIndexError::SizeOverflow)?;
        let mut pointers = filled(bits.div_ceil(64), 0u64)?;
        let mut rank = filled(words.checked_add(1).ok_or(InverseIndexError::SizeOverflow)?, 0usize)?;
        for i in 0..words { rank[i + 1] = rank[i] + marks[i].count_ones() as usize; }
        let mut index = 0;
        for previous in back { if previous != length {
            set_field(&mut pointers, width, index, previous); index += 1;
        } }
        debug_assert_eq!(index, work.shortcuts);
        Ok((Self { length, stride, width, marks, rank, pointers }, work))
    }

    pub fn len(&self) -> usize { self.length }
    pub fn is_empty(&self) -> bool { self.length == 0 }

    pub fn memory(&self) -> InverseIndexMemory {
        let shortcuts = self.rank.last().copied().unwrap_or(0);
        InverseIndexMemory { mark_bits: self.length, pointer_bits: shortcuts * self.width as usize,
            pointer_width: self.width, shortcuts, rank_entries: self.rank.len(),
            heap_bytes: (self.marks.capacity() + self.pointers.capacity()) * size_of::<u64>()
                + self.rank.capacity() * size_of::<usize>(), header_bytes: size_of::<Self>() }
    }

    /// Returns a preimage checked with a final forward call. At most two stride-
    /// bounded walks are attempted, including if a prover-side helper is damaged.
    /// For the original permutation the two walks partition one sampled arc,
    /// so together they need at most min(stride, length) forward evaluations.
    pub fn invert(&self, value: usize, mut forward: impl FnMut(usize) -> Option<usize>)
        -> Option<(usize, InverseQueryWork)>
    {
        if value >= self.length { return None; }
        let mut work = InverseQueryWork::default(); let mut at = value;
        let bound = self.stride.min(self.length);
        for _ in 0..bound {
            work.mark_reads += 1;
            let word = *self.marks.get(at / 64)?;
            if (word >> (at % 64)) & 1 != 0 {
                let before = (word & ((1u64 << (at % 64)) - 1)).count_ones() as usize;
                let index = self.rank.get(at / 64)?.checked_add(before)?;
                at = field(&self.pointers, self.width, index)?;
                work.shortcut_reads += 1;
                for _ in 0..bound {
                    if at >= self.length { return None; }
                    work.forward_evaluations += 1; let next = forward(at)?;
                    if next >= self.length { return None; }
                    if next == value { return Some((at, work)); }
                    at = next;
                }
                return None;
            }
            work.forward_evaluations += 1; let next = forward(at)?;
            if next >= self.length { return None; }
            if next == value { return Some((at, work)); }
            at = next;
        }
        None
    }
}

#[cfg(test)]
#[path = "implicit_inverse_tests.rs"]
mod tests;
