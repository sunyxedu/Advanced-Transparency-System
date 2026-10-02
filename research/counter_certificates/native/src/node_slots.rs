use crate::{ArchiveError, Interval, SegmentWork};
use crate::segments::Segments;

/// Stable slot of a nonleaf interval in source-closure order, then ascending
/// height. Addressing depends only on this interval, never the current prefix.
fn slot_id(interval: Interval) -> Option<usize> {
    let end = interval.end()?;
    if interval.height == 0 { return None; }
    end.checked_sub(end.count_ones() as usize)?
        .checked_sub(end.trailing_zeros() as usize)?
        .checked_add(interval.height as usize - 1)
}

/// Reserve all closed intervals on each source event, then fill slots in any
/// completion order. Reservation adds v_2(count) items to one segmented arena.
#[derive(Debug)]
pub(crate) struct NodeSlots<T> { count: usize, slots: Segments<Option<T>> }

impl<T> Default for NodeSlots<T> {
    fn default() -> Self { Self { count: 0, slots: Segments::default() } }
}

impl<T> NodeSlots<T> {
    pub fn reserve_next(&mut self, count: usize) -> Result<SegmentWork, ArchiveError> {
        if self.count.checked_add(1) != Some(count) { return Err(ArchiveError::Invariant); }
        let total = count - count.count_ones() as usize;
        if self.slots.len() > total { return Err(ArchiveError::Invariant); }
        let mut work = SegmentWork::default();
        while self.slots.len() < total { work += self.slots.push(None)?; }
        self.count = count;
        Ok(work)
    }

    pub fn publish(&mut self, interval: Interval, value: T) -> Result<(), ArchiveError> {
        if interval.end().is_none_or(|end| end > self.count) { return Err(ArchiveError::InvalidInterval); }
        let index = slot_id(interval).ok_or(ArchiveError::InvalidInterval)?;
        let slot = self.slots.get_mut(index).ok_or(ArchiveError::InvalidInterval)?;
        if slot.is_some() { return Err(ArchiveError::Invariant); }
        *slot = Some(value);
        Ok(())
    }

    pub fn get(&self, interval: Interval) -> Option<&T> {
        if interval.end()? > self.count { return None; }
        self.slots.get(slot_id(interval)?)?.as_ref()
    }

    pub fn iter(&self) -> impl Iterator<Item = &T> { self.slots.iter().filter_map(Option::as_ref) }
    pub fn heap_bytes(&self) -> usize { self.slots.heap_bytes() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_closure_slots_match_independent_binary_carries_and_allow_delayed_publication() {
        let mut nodes = NodeSlots::default();
        let mut stack = Vec::<Interval>::new();
        let mut oracle = Vec::new();
        for end in 1..=4097usize {
            let work = nodes.reserve_next(end).unwrap();
            assert_eq!(work.items, end.trailing_zeros() as usize);
            assert!(work.descriptor_items_at_growth <= (usize::BITS - end.leading_zeros()) as usize);
            stack.push(Interval { start: end - 1, height: 0 });
            while stack.len() >= 2 && stack[stack.len() - 1].height == stack[stack.len() - 2].height {
                let right = stack.pop().unwrap();
                let left = stack.pop().unwrap();
                let parent = Interval { start: left.start, height: left.height + 1 };
                assert_eq!(parent.children(), Some((left, right)));
                assert_eq!(slot_id(parent), Some(oracle.len()));
                assert!(nodes.get(parent).is_none());
                oracle.push(parent);
                stack.push(parent);
            }
            assert_eq!(oracle.len(), end - end.count_ones() as usize);
            assert_eq!(nodes.slots.len(), oracle.len());
        }
        // An order deliberately unrelated to either source closure or height.
        for (index, &interval) in oracle.iter().enumerate().rev() {
            nodes.publish(interval, index).unwrap();
            assert_eq!(nodes.get(interval), Some(&index));
            assert_eq!(nodes.publish(interval, index), Err(ArchiveError::Invariant));
        }
        for (index, &interval) in oracle.iter().enumerate() { assert_eq!(nodes.get(interval), Some(&index)); }
        assert_eq!(nodes.iter().count(), oracle.len());
        assert!(nodes.heap_bytes() > 0);
        assert_eq!(nodes.reserve_next(4097), Err(ArchiveError::Invariant));
        assert_eq!(nodes.reserve_next(4099), Err(ArchiveError::Invariant));
        for interval in [Interval { start: 0, height: 0 }, Interval { start: 1, height: 1 },
            Interval { start: 4096, height: 1 }, Interval { start: usize::MAX, height: 1 },
            Interval { start: 0, height: usize::BITS }] {
            assert!(nodes.get(interval).is_none());
            assert_eq!(nodes.publish(interval, 0), Err(ArchiveError::InvalidInterval));
        }
    }

    #[test]
    fn closure_slot_formula_handles_high_word_bits_without_shifting_past_word_width() {
        for end in [2usize, 4, 6, 1usize << (usize::BITS - 1), usize::MAX - 1] {
            let total: usize = (1..usize::BITS).map(|h| end >> h).sum();
            for height in 1..=end.trailing_zeros() {
                let interval = Interval { start: end - (1usize << height), height };
                assert_eq!(slot_id(interval), Some(total - end.trailing_zeros() as usize + height as usize - 1));
            }
        }
        assert_eq!(slot_id(Interval { start: usize::MAX - 1, height: 1 }), None);
    }
}
