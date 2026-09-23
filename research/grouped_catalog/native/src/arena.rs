use crate::bits::WordStorage;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WordArenaWork {
    pub pushed_words: usize,
    pub block_allocations: usize,
    pub directory_allocations: usize,
    pub copied_words: usize,
}

/// Exponential blocks for shared rank planes. Allocation calls use the stated
/// allocator model; no old words or directory entries move during append.
#[derive(Debug, Default)]
pub(crate) struct WordArena {
    blocks: Vec<Vec<u64>>,
    len: usize,
    capacity_words: usize,
    work: WordArenaWork,
}

impl Clone for WordArena {
    fn clone(&self) -> Self {
        let mut result = Self::default();
        if !self.blocks.is_empty() {
            result.blocks = Vec::with_capacity(usize::BITS as usize);
            result.work.directory_allocations = 1;
        }
        for block in &self.blocks {
            // A plain Vec clone could discard the last block's spare capacity,
            // causing a later append to copy data unexpectedly.
            let mut copied = Vec::with_capacity(block.capacity());
            copied.extend_from_slice(block);
            result.capacity_words += copied.capacity();
            result.blocks.push(copied);
            result.work.block_allocations += 1;
        }
        result.len = self.len;
        result.work.copied_words = self.len;
        result
    }
}

impl WordArena {
    pub(crate) fn len(&self) -> usize { self.len }
    pub(crate) fn work(&self) -> WordArenaWork { self.work }
    pub(crate) fn allocated_heap_bytes(&self) -> usize {
        self.capacity_words * 8 + self.blocks.capacity() * std::mem::size_of::<Vec<u64>>()
    }

    fn location(index: usize) -> (usize, usize) {
        let block = (index + 1).ilog2();
        (block as usize, index - ((1usize << block) - 1))
    }

    pub(crate) fn push(&mut self, word: u64) {
        let next = self.len.checked_add(1).expect("representable word arena");
        let (block, offset) = Self::location(self.len);
        if block == self.blocks.len() {
            if self.blocks.is_empty() {
                self.blocks = Vec::with_capacity(usize::BITS as usize);
                self.work.directory_allocations += 1;
            }
            assert!(self.blocks.len() < self.blocks.capacity());
            let words = Vec::with_capacity(1usize << block);
            self.capacity_words += words.capacity();
            self.blocks.push(words);
            self.work.block_allocations += 1;
        }
        let words = &mut self.blocks[block];
        assert_eq!(words.len(), offset);
        assert!(words.len() < words.capacity());
        words.push(word);
        self.len = next;
        self.work.pushed_words += 1;
    }
}

impl WordStorage for WordArena {
    fn read_word(&self, index: usize) -> u64 {
        assert!(index < self.len);
        let (block, offset) = Self::location(index);
        self.blocks[block][offset]
    }

    fn write_word(&mut self, index: usize, value: u64) {
        assert!(index < self.len);
        let (block, offset) = Self::location(index);
        self.blocks[block][offset] = value;
    }

    #[cfg(test)]
    fn grow_zeroed(&mut self, words: usize) {
        while self.len < words { self.push(0); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_arena_preserves_old_addresses_and_counts_every_new_allocation() {
        let mut arena = WordArena::default();
        let mut expected = Vec::new();
        assert_eq!(arena.allocated_heap_bytes(), 0);
        for index in 0..8193usize {
            let pointers: Vec<_> = arena.blocks.iter().map(Vec::as_ptr).collect();
            let before = arena.work();
            let value = (index as u64).wrapping_mul(73151) ^ 98734;
            arena.push(value);
            expected.push(value);
            for (block, pointer) in arena.blocks.iter().zip(pointers) { assert_eq!(block.as_ptr(), pointer); }
            let after = arena.work();
            assert_eq!(after.pushed_words, before.pushed_words + 1);
            assert!(after.block_allocations - before.block_allocations <= 1);
            assert!(after.directory_allocations - before.directory_allocations <= 1);
            assert_eq!(after.copied_words, 0);
            assert!(arena.capacity_words < 2 * arena.len());
            assert_eq!(arena.blocks.capacity(), usize::BITS as usize);
            for probe in [0, index / 2, index] { assert_eq!(arena.read_word(probe), expected[probe]); }
            if index % 7 == 0 {
                expected[index / 2] ^= 19;
                arena.write_word(index / 2, expected[index / 2]);
            }
        }
        for (index, &value) in expected.iter().enumerate() { assert_eq!(arena.read_word(index), value); }
        assert_eq!(arena.work().block_allocations, 1 + arena.len().ilog2() as usize);
        assert_eq!(arena.work().directory_allocations, 1);
    }

    #[test]
    fn cloned_word_arenas_preserve_unfilled_block_capacity() {
        for count in [0, 1, 2, 4, 7, 16, 33, 255, 511] {
            let mut original = WordArena::default();
            for index in 0..count { original.push(index as u64); }
            let mut copied = original.clone();
            assert_eq!(copied.work().copied_words, count);
            for index in count..2 * count + 7 {
                let pointers: Vec<_> = copied.blocks.iter().map(Vec::as_ptr).collect();
                copied.push(index as u64);
                for (block, pointer) in copied.blocks.iter().zip(pointers) { assert_eq!(block.as_ptr(), pointer); }
                assert_eq!(copied.work().copied_words, count);
            }
            for index in 0..copied.len() { assert_eq!(copied.read_word(index), index as u64); }
            assert_eq!(original.len(), count);
        }
    }
}
