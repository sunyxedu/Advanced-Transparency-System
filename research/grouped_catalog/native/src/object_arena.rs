use std::ops::{Index, IndexMut};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ObjectArenaWork {
    pub pushed_items: usize,
    pub block_allocations: usize,
    pub directory_allocations: usize,
    pub copied_items: usize,
}

/// Append-only retained objects. Older entries and descriptors do not move.
/// Allocation/free latency uses the stated memory model; owned heaps are extra.
#[derive(Debug)]
pub(crate) struct ObjectArena<T> {
    blocks: Vec<Vec<T>>,
    len: usize,
    capacity: usize,
    work: ObjectArenaWork,
}

impl<T> Default for ObjectArena<T> {
    fn default() -> Self {
        Self { blocks: Vec::new(), len: 0, capacity: 0, work: ObjectArenaWork::default() }
    }
}

impl<T: Clone> Clone for ObjectArena<T> {
    fn clone(&self) -> Self {
        let mut result = Self::default();
        if !self.blocks.is_empty() {
            result.blocks = Vec::with_capacity(usize::BITS as usize);
            result.work.directory_allocations = 1;
        }
        for (index, block) in self.blocks.iter().enumerate() {
            let capacity = if std::mem::size_of::<T>() == 0 { 1usize << index } else { block.capacity() };
            let mut copied = Vec::with_capacity(capacity);
            copied.extend(block.iter().cloned());
            result.capacity += if std::mem::size_of::<T>() == 0 { capacity } else { copied.capacity() };
            result.blocks.push(copied);
            result.work.block_allocations += usize::from(std::mem::size_of::<T>() != 0);
        }
        result.len = self.len;
        result.work.copied_items = self.len;
        result
    }
}

impl<T> ObjectArena<T> {
    pub(crate) fn len(&self) -> usize { self.len }
    pub(crate) fn capacity(&self) -> usize { self.capacity }
    pub(crate) fn work(&self) -> ObjectArenaWork { self.work }
    pub(crate) fn allocated_heap_bytes(&self) -> usize {
        self.capacity * std::mem::size_of::<T>()
            + self.blocks.capacity() * std::mem::size_of::<Vec<T>>()
    }

    fn location(index: usize) -> (usize, usize) {
        let block = (index + 1).ilog2();
        (block as usize, index - ((1usize << block) - 1))
    }

    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len { return None; }
        let (block, offset) = Self::location(index);
        Some(&self.blocks[block][offset])
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len { return None; }
        let (block, offset) = Self::location(index);
        Some(&mut self.blocks[block][offset])
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &T> {
        self.blocks.iter().flatten()
    }

    pub(crate) fn push(&mut self, value: T) {
        let next = self.len.checked_add(1).expect("representable object arena");
        let (block, offset) = Self::location(self.len);
        if block == self.blocks.len() {
            if self.blocks.is_empty() {
                self.blocks = Vec::with_capacity(usize::BITS as usize);
                self.work.directory_allocations += 1;
            }
            assert!(self.blocks.len() < self.blocks.capacity());
            let requested = 1usize << block;
            let entries = Vec::with_capacity(requested);
            self.capacity += if std::mem::size_of::<T>() == 0 { requested } else { entries.capacity() };
            self.blocks.push(entries);
            self.work.block_allocations += usize::from(std::mem::size_of::<T>() != 0);
        }
        let entries = &mut self.blocks[block];
        assert_eq!(entries.len(), offset);
        assert!(entries.len() < entries.capacity());
        entries.push(value);
        self.len = next;
        self.work.pushed_items += 1;
    }
}

impl<T> Index<usize> for ObjectArena<T> {
    type Output = T;
    fn index(&self, index: usize) -> &T { self.get(index).expect("existing arena item") }
}

impl<T> IndexMut<usize> for ObjectArena<T> {
    fn index_mut(&mut self, index: usize) -> &mut T { self.get_mut(index).expect("existing arena item") }
}

impl<T> FromIterator<T> for ObjectArena<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut result = Self::default();
        for value in iter { result.push(value); }
        result
    }
}

#[cfg(test)]
#[path = "object_arena_tests.rs"]
mod tests;
