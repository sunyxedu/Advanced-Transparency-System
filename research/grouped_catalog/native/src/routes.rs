use crate::{ArchiveLayout, BuildError, BuildStats, ObjectArenaWork, RankLayout, RankPlane, SelectIndex};
use crate::object_arena::ObjectArena;
use crate::route_build::RoutingBuilder;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedPosition {
    pub position: usize,
    pub jumps: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RoutedRank {
    pub interval: usize,
    pub rank: usize,
    pub jumps: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoutingWork {
    pub interval_body_steps: usize,
    pub run_allocations: usize,
    pub label_allocations: usize,
    pub merged_records: usize,
    pub key_comparisons: usize,
    pub projected_labels: usize,
    pub group_key_comparisons: usize,
    pub group_boundaries: usize,
    pub rank_body_steps: usize,
    pub rank_zeroed_words: usize,
    pub select_body_steps: usize,
    pub select_zeroed_words: usize,
    pub rank: BuildStats,
}

impl RoutingWork {
    pub(crate) fn add_interval(&mut self, work: Self) {
        self.interval_body_steps += work.interval_body_steps;
        self.run_allocations += work.run_allocations;
        self.label_allocations += work.label_allocations;
        self.merged_records += work.merged_records;
        self.key_comparisons += work.key_comparisons;
        self.projected_labels += work.projected_labels;
        self.group_key_comparisons += work.group_key_comparisons;
        self.group_boundaries += work.group_boundaries;
        self.rank_body_steps += work.rank_body_steps;
        self.rank_zeroed_words += work.rank_zeroed_words;
        self.select_body_steps += work.select_body_steps;
        self.select_zeroed_words += work.select_zeroed_words;
        let stats = work.rank;
        self.rank.symbol_visits += stats.symbol_visits;
        self.rank.histogram_cells_written += stats.histogram_cells_written;
        self.rank.counter_reset_cells += stats.counter_reset_cells;
        self.rank.packed_fields_written += stats.packed_fields_written;
        self.rank.scratch_words = self.rank.scratch_words.max(stats.scratch_words);
    }
}

/// Synchronous routing component with segmented retained source/helper arrays.
/// Key comparisons have the cost of K::cmp. Keys represent immutable source data.
#[derive(Clone, Debug)]
pub struct RoutingArchive<K> {
    pub(crate) layout: ArchiveLayout,
    pub(crate) keys: ObjectArena<K>,
    pub(crate) cover: Vec<Option<Vec<usize>>>,
    pub(crate) planes: Vec<Vec<RankPlane>>,
    pub(crate) groups: Vec<ObjectArena<SelectIndex>>,
    pub(crate) work: RoutingWork,
}

impl<K: Ord> Default for RoutingArchive<K> {
    fn default() -> Self { Self::new() }
}

impl<K: Ord> RoutingArchive<K> {
    pub fn new() -> Self {
        Self::with_layout(ArchiveLayout::default())
    }

    pub fn with_layout(layout: ArchiveLayout) -> Self {
        Self { layout, keys: ObjectArena::default(), cover: Vec::new(), planes: Vec::new(),
               groups: Vec::new(), work: RoutingWork::default() }
    }

    pub fn layout(&self) -> ArchiveLayout { self.layout }
    pub fn len(&self) -> usize { self.keys.len() }
    pub fn is_empty(&self) -> bool { self.keys.len() == 0 }
    pub fn work(&self) -> RoutingWork { self.work }
    pub fn key(&self, position: usize) -> Option<&K> { self.keys.get(position) }

    pub fn routing_payload_bits(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::payload_bits).sum::<usize>()
            + self.group_payload_bits()
    }

    pub fn group_payload_bits(&self) -> usize {
        self.groups.iter().flat_map(ObjectArena::iter).map(SelectIndex::payload_bits).sum()
    }

    pub fn routing_sequences(&self) -> usize {
        self.planes.iter().map(Vec::len).sum()
    }

    pub fn routing_heap_bytes(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::allocated_heap_bytes).sum::<usize>()
            + self.planes.capacity() * std::mem::size_of::<Vec<RankPlane>>()
            + self.planes.iter().map(|plane| plane.capacity() * std::mem::size_of::<RankPlane>()).sum::<usize>()
            + self.groups.capacity() * std::mem::size_of::<ObjectArena<SelectIndex>>()
            + self.groups.iter().map(|plane| plane.allocated_heap_bytes()
                + plane.iter().map(SelectIndex::allocated_heap_bytes).sum::<usize>()).sum::<usize>()
    }

    pub fn cover_records(&self) -> usize {
        self.cover.iter().flatten().map(Vec::len).sum()
    }

    pub fn cover_capacity_words(&self) -> usize {
        self.cover.iter().flatten().map(Vec::capacity).sum()
    }

    pub fn source_key_capacity(&self) -> usize { self.keys.capacity() }
    pub fn source_key_heap_bytes(&self) -> usize { self.keys.allocated_heap_bytes() }
    pub fn source_arena_work(&self) -> ObjectArenaWork { self.keys.work() }
    pub fn group_arena_work(&self, height: u32) -> Option<ObjectArenaWork> {
        Some(self.groups.get(height as usize)?.work())
    }

    pub(crate) fn ensure_height(&mut self, height: usize) {
        self.cover.resize_with(self.cover.len().max(height + 1), || None);
        self.planes.resize_with(self.planes.len().max(height + 1), Vec::new);
        self.groups.resize_with(self.groups.len().max(height + 1), ObjectArena::default);
    }

    pub fn append(&mut self, key: K) -> Result<(), BuildError> {
        self.append_observed(key, |_, _, _, _| {})
    }

    pub(crate) fn check_append(&self) -> Result<(), BuildError> {
        let position = self.keys.len();
        let new_len = position.checked_add(1).ok_or(BuildError::SizeOverflow)?;
        for height in 1..=new_len.trailing_zeros() {
            for row in 0..self.layout.rows(height) {
                let layout = RankLayout::new(1usize << height, self.layout.jump_bits(height, row).unwrap())?;
                layout.slot_bits().checked_mul(new_len >> height).ok_or(BuildError::SizeOverflow)?;
            }
        }
        Ok(())
    }

    pub(crate) fn append_observed<F>(&mut self, key: K, mut observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, &[usize], &ObjectArena<K>) {
        self.check_append()?;
        let position = self.keys.len();
        self.keys.push(key);
        let mut sorted = vec![position];
        observe(0, position, &sorted, &self.keys);
        let mut height = 0;
        loop {
            self.ensure_height(height);
            let Some(left) = self.cover[height].take() else {
                self.cover[height] = Some(sorted);
                break;
            };
            let length = left.len() + sorted.len();
            height += 1;
            self.ensure_height(height);
            let start = self.keys.len() - length;
            let interval = start >> height;
            let rows = self.layout.rows(height as u32);
            if self.planes[height].is_empty() {
                for row in 0..rows {
                    self.planes[height].push(RankPlane::new(
                        RankLayout::new(length, self.layout.jump_bits(height as u32, row).unwrap()).expect("prechecked layout")));
                }
            }
            for row in 0..rows {
                let jump = self.layout.jump_bits(height as u32, row).unwrap();
                let target_height = height - jump as usize;
                if target_height != 0 {
                    assert!(self.groups[target_height].len() >= ((interval + 1) << jump),
                        "descendant helpers must be completely published");
                }
            }
            let mut build = RoutingBuilder::new(height as u32, interval, left, sorted)?;
            build.advance(&self.keys, &mut self.planes[height], usize::MAX)?;
            let product = build.finish()?;
            self.work.add_interval(product.work);
            sorted = product.sorted;
            assert_eq!(self.groups[height].len(), interval);
            // One retained header append, without moving earlier headers.
            self.groups[height].push(product.groups);
            observe(height as u32, interval, &sorted, &self.keys);
        }
        Ok(())
    }

    pub fn group_count(&self, height: u32, interval: usize) -> Option<usize> {
        if height == 0 { return (interval < self.keys.len()).then_some(1); }
        Some(self.groups.get(height as usize)?.get(interval)?.ones())
    }

    pub fn decode_group(&self, height: u32, interval: usize, group_rank: usize) -> Option<DecodedPosition> {
        let rank = self.group_start(height, interval, group_rank)?;
        self.decode(height, interval, rank)
    }

    pub fn group_start(&self, height: u32, interval: usize, group_rank: usize) -> Option<usize> {
        if height == 0 {
            return (group_rank == 0 && interval < self.keys.len()).then_some(0);
        }
        self.groups.get(height as usize)?.get(interval)?.select(group_rank)
    }

    pub fn route_to_height(&self, mut height: u32, mut interval: usize, mut rank: usize,
                           target: u32) -> Option<RoutedRank> {
        if target > height || rank >= 1usize.checked_shl(height)? { return None; }
        if height == 0 {
            if interval >= self.keys.len() { return None; }
        } else if interval >= self.groups.get(height as usize)?.len() {
            return None;
        }
        let mut jumps = 0;
        while height != target {
            let (row, span) = self.layout.step(height, target)?;
            let plane = self.planes.get(height as usize)?.get(row as usize)?;
            let (symbol, next_rank) = plane.query(interval, rank)?;
            interval = interval.checked_mul(1usize.checked_shl(span)?)?.checked_add(symbol as usize)?;
            rank = next_rank;
            height -= span;
            jumps += 1;
        }
        Some(RoutedRank { interval, rank, jumps })
    }

    pub fn decode(&self, height: u32, interval: usize, rank: usize) -> Option<DecodedPosition> {
        let routed = self.route_to_height(height, interval, rank, 0)?;
        (routed.rank == 0 && routed.interval < self.keys.len())
            .then_some(DecodedPosition { position: routed.interval, jumps: routed.jumps })
    }
}

#[cfg(test)]
#[path = "routing_build_tests.rs"]
mod routing_build_tests;
