use std::ops::{AddAssign, Index, IndexMut};
use crate::Error;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SegmentWork {
    pub items: usize,
    pub block_allocations: usize,
    pub descriptor_growths: usize,
    /// Upper bound on Vec<T> descriptors moved by directory growth. Element
    /// payloads in older blocks never move; allocator in-place growth may avoid
    /// even these descriptor copies.
    pub descriptor_items_at_growth: usize,
}

impl AddAssign for SegmentWork {
    fn add_assign(&mut self, other: Self) {
        self.items += other.items;
        self.block_allocations += other.block_allocations;
        self.descriptor_growths += other.descriptor_growths;
        self.descriptor_items_at_growth += other.descriptor_items_at_growth;
    }
}

/// Geometric blocks with a growing descriptor directory. Unlike a fixed
/// machine-width directory per key, aggregate directory capacity is O(total
/// items). Growing one directory moves O(log(len+2)) descriptors at worst.
/// Allocations reserve uninitialized capacity; OS allocation latency is outside
/// this word-operation model. No unsafe code or old-element copying is used.
#[derive(Debug)]
pub(crate) struct Segments<T> {
    blocks: Vec<Vec<T>>,
    len: usize,
    capacity: usize,
    work: SegmentWork,
}

impl<T> Default for Segments<T> {
    fn default() -> Self { Self { blocks: Vec::new(), len: 0, capacity: 0, work: SegmentWork::default() } }
}

impl<T> Segments<T> {
    pub fn len(&self) -> usize { self.len }
    #[cfg(test)]
    pub fn work(&self) -> SegmentWork { self.work }
    pub fn heap_bytes(&self) -> usize {
        self.blocks.capacity() * std::mem::size_of::<Vec<T>>()
            + self.blocks.iter().map(|block| block.capacity() * std::mem::size_of::<T>()).sum::<usize>()
    }
    pub fn iter(&self) -> impl Iterator<Item = &T> { self.blocks.iter().flatten() }

    fn location(index: usize) -> Option<(usize, usize)> {
        let height = index.checked_add(1)?.ilog2();
        Some((height as usize, index - ((1usize << height) - 1)))
    }

    pub fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len { return None; }
        let (block, at) = Self::location(index)?;
        self.blocks[block].get(at)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len { return None; }
        let (block, at) = Self::location(index)?;
        self.blocks[block].get_mut(at)
    }

    pub fn push(&mut self, value: T) -> Result<SegmentWork, Error> {
        let next = self.len.checked_add(1).ok_or(Error::SizeOverflow)?;
        let (block, at) = Self::location(self.len).ok_or(Error::SizeOverflow)?;
        let mut work = SegmentWork { items: 1, ..Default::default() };
        if block == self.blocks.len() {
            let requested = 1usize.checked_shl(block as u32).ok_or(Error::SizeOverflow)?;
            requested.checked_mul(std::mem::size_of::<T>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
            let capacity = self.capacity.checked_add(requested).ok_or(Error::SizeOverflow)?;
            if self.blocks.len() == self.blocks.capacity() {
                let slots = self.blocks.len().checked_mul(2).ok_or(Error::SizeOverflow)?.max(1);
                slots.checked_mul(std::mem::size_of::<Vec<T>>()).filter(|&bytes| bytes <= isize::MAX as usize).ok_or(Error::SizeOverflow)?;
                work.descriptor_growths = 1;
                work.descriptor_items_at_growth = self.blocks.len();
                self.blocks.reserve_exact(slots - self.blocks.len());
            }
            self.blocks.push(Vec::with_capacity(requested));
            self.capacity = capacity;
            work.block_allocations = usize::from(std::mem::size_of::<T>() != 0);
        }
        assert_eq!(self.blocks[block].len(), at);
        assert!(self.blocks[block].len() < self.blocks[block].capacity());
        self.blocks[block].push(value);
        self.len = next;
        self.work += work;
        Ok(work)
    }
}

impl<T> Index<usize> for Segments<T> {
    type Output = T;
    fn index(&self, index: usize) -> &T { self.get(index).expect("existing segmented item") }
}
impl<T> IndexMut<usize> for Segments<T> {
    fn index_mut(&mut self, index: usize) -> &mut T { self.get_mut(index).expect("existing segmented item") }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Positions<'a> { storage: Option<&'a Segments<usize>>, first: Option<&'a usize>, start: usize, len: usize }

impl<'a> Positions<'a> {
    pub fn empty() -> Self { Self { storage: None, first: None, start: 0, len: 0 } }
    #[cfg(test)]
    pub fn all(storage: &'a Segments<usize>) -> Self { Self { storage: Some(storage), first: None, start: 0, len: storage.len() } }
    pub fn with_first(first: &'a usize, tail: Option<&'a Segments<usize>>) -> Self {
        Self { storage: tail, first: Some(first), start: 0, len: 1 + tail.map_or(0, Segments::len) }
    }
    pub fn len(self) -> usize { self.len }
    pub fn is_empty(self) -> bool { self.len == 0 }
    pub fn prefix(self, limit: usize) -> Self { Self { len: self.len.min(limit), ..self } }
    pub fn range(self, start: usize, end: usize) -> Self {
        assert!(start <= end && end <= self.len);
        Self { start: self.start + start, len: end - start, ..self }
    }
    fn get(self, index: usize) -> Option<&'a usize> {
        if index >= self.len { return None; }
        let at = self.start + index;
        if let Some(first) = self.first {
            if at == 0 { Some(first) } else { self.storage?.get(at - 1) }
        } else { self.storage?.get(at) }
    }
    pub fn last(self) -> Option<&'a usize> { self.get(self.len.checked_sub(1)?) }
    pub fn iter(self) -> impl Iterator<Item = &'a usize> { (0..self.len).map(move |i| self.get(i).unwrap()) }
    pub fn partition_point(self, mut predicate: impl FnMut(&usize) -> bool) -> usize {
        let (mut lo, mut hi) = (0, self.len);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if predicate(&self[mid]) { lo = mid + 1; } else { hi = mid; }
        }
        lo
    }
}

impl Index<usize> for Positions<'_> {
    type Output = usize;
    fn index(&self, index: usize) -> &usize { self.get(index).expect("position inside bounded historical view") }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;
    use super::*;

    #[test]
    fn segmented_payloads_remain_stable_and_directory_growth_is_charged() {
        let mut arena = Segments::default();
        let mut addresses = Vec::new();
        for i in 0..4097usize {
            let work = arena.push(i * 3).unwrap();
            let bits = (usize::BITS - (i + 1).leading_zeros()) as usize;
            assert!(work.descriptor_items_at_growth <= bits);
            addresses.push((&arena[i] as *const usize) as usize);
            if work.block_allocations != 0 || i == 4096 {
                for (index, &address) in addresses.iter().enumerate() {
                    assert_eq!(arena[index], index * 3);
                    assert_eq!((&arena[index] as *const usize) as usize, address);
                }
                assert!(arena.capacity < 2 * arena.len() + 1);
                assert!(arena.blocks.capacity() <= 2 * arena.blocks.len());
                let expected = arena.blocks.capacity() * std::mem::size_of::<Vec<usize>>()
                    + arena.blocks.iter().map(|block| block.capacity() * std::mem::size_of::<usize>()).sum::<usize>();
                assert_eq!(arena.heap_bytes(), expected);
            }
        }
        for prefix in [0, 1, 2, 17, 127, 256, 4097] {
            let view = Positions::all(&arena).prefix(prefix);
            for bound in [0, 1, 3, 17, 382, 20000] {
                assert_eq!(view.partition_point(|&value| value < bound), (0..prefix).take_while(|&i| i * 3 < bound).count());
            }
            let lo = prefix / 3;
            let hi = prefix * 2 / 3;
            assert_eq!(view.range(lo, hi).iter().copied().collect::<Vec<_>>(), (lo..hi).map(|i| i * 3).collect::<Vec<_>>());
        }
        assert_eq!(Segments::<usize>::location(usize::MAX), None);
        assert_eq!(arena.get(usize::MAX), None);
        assert_eq!(Positions::empty().last(), None);
        assert_eq!(Positions::empty().partition_point(|_| true), 0);
        assert_eq!(arena.iter().count(), 4097);
        assert_eq!(arena.work().items, 4097);
    }

    #[test]
    fn per_key_directories_have_linear_total_capacity_and_owned_values_drop_once() {
        for sizes in [vec![1; 1024], vec![1024], (1..=128).collect()] {
            let mut groups = Vec::new();
            for &size in &sizes {
                let mut group = Segments::default();
                for i in 0..size { group.push(i).unwrap(); }
                groups.push(group);
            }
            let total: usize = sizes.iter().sum();
            assert!(groups.iter().map(|group| group.blocks.capacity()).sum::<usize>() <= 2 * total);
            assert!(groups.iter().map(|group| group.capacity).sum::<usize>() <= 2 * total);
        }
        struct Owned(Rc<Cell<usize>>);
        impl Drop for Owned { fn drop(&mut self) { self.0.set(self.0.get() + 1); } }
        let drops = Rc::new(Cell::new(0));
        {
            let mut arena = Segments::default();
            for _ in 0..257 { arena.push(Owned(drops.clone())).unwrap(); }
            assert_eq!(drops.get(), 0);
        }
        assert_eq!(drops.get(), 257);
    }
}
