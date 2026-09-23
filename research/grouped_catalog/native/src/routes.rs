use crate::{BuildError, BuildStats, RankAppendWork, RankLayout, RankPlane, SelectIndex};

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
    fn add_rank(&mut self, work: RankAppendWork) {
        self.rank_body_steps += work.steps;
        self.rank_zeroed_words += work.zeroed_words;
        let stats = work.stats;
        self.rank.symbol_visits += stats.symbol_visits;
        self.rank.histogram_cells_written += stats.histogram_cells_written;
        self.rank.counter_reset_cells += stats.counter_reset_cells;
        self.rank.packed_fields_written += stats.packed_fields_written;
        self.rank.scratch_words = self.rank.scratch_words.max(stats.scratch_words);
    }
}

/// Synchronous routing component with amortized buffer growth.
/// Key comparisons have the cost of K::cmp. Keys represent immutable source data.
#[derive(Clone, Debug)]
pub struct RoutingArchive<K> {
    keys: Vec<K>,
    cover: Vec<Option<Vec<usize>>>,
    planes: Vec<Vec<RankPlane>>,
    groups: Vec<Vec<SelectIndex>>,
    work: RoutingWork,
}

impl<K: Ord> Default for RoutingArchive<K> {
    fn default() -> Self { Self::new() }
}

impl<K: Ord> RoutingArchive<K> {
    pub fn new() -> Self {
        Self { keys: Vec::new(), cover: Vec::new(), planes: Vec::new(),
               groups: Vec::new(), work: RoutingWork::default() }
    }

    pub fn len(&self) -> usize { self.keys.len() }
    pub fn is_empty(&self) -> bool { self.keys.is_empty() }
    pub fn work(&self) -> RoutingWork { self.work }
    pub fn key(&self, position: usize) -> Option<&K> { self.keys.get(position) }

    pub fn routing_payload_bits(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::payload_bits).sum::<usize>()
            + self.group_payload_bits()
    }

    pub fn group_payload_bits(&self) -> usize {
        self.groups.iter().flatten().map(SelectIndex::payload_bits).sum()
    }

    pub fn routing_sequences(&self) -> usize {
        self.planes.iter().map(Vec::len).sum()
    }

    pub fn routing_heap_bytes(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::allocated_heap_bytes).sum::<usize>()
            + self.planes.capacity() * std::mem::size_of::<Vec<RankPlane>>()
            + self.planes.iter().map(|plane| plane.capacity() * std::mem::size_of::<RankPlane>()).sum::<usize>()
            + self.groups.capacity() * std::mem::size_of::<Vec<SelectIndex>>()
            + self.groups.iter().map(|plane| plane.capacity() * std::mem::size_of::<SelectIndex>()
                + plane.iter().map(SelectIndex::allocated_heap_bytes).sum::<usize>()).sum::<usize>()
    }

    pub fn cover_records(&self) -> usize {
        self.cover.iter().flatten().map(Vec::len).sum()
    }

    pub fn cover_capacity_words(&self) -> usize {
        self.cover.iter().flatten().map(Vec::capacity).sum()
    }

    pub fn source_key_capacity(&self) -> usize { self.keys.capacity() }

    fn ensure_height(&mut self, height: usize) {
        self.cover.resize_with(self.cover.len().max(height + 1), || None);
        self.planes.resize_with(self.planes.len().max(height + 1), Vec::new);
        self.groups.resize_with(self.groups.len().max(height + 1), Vec::new);
    }

    pub fn append(&mut self, key: K) -> Result<(), BuildError> {
        self.append_observed(key, |_, _, _, _| {})
    }

    pub(crate) fn append_observed<F>(&mut self, key: K, mut observe: F) -> Result<(), BuildError>
    where F: FnMut(u32, usize, &[usize], &[K]) {
        let position = self.keys.len();
        let new_len = position.checked_add(1).ok_or(BuildError::SizeOverflow)?;
        // Check new layout sizes before publishing the source key or consuming a cover.
        for height in 1..=new_len.trailing_zeros() {
            for level in 0..=height.trailing_zeros() {
                let layout = RankLayout::new(1usize << height, 1u32 << level)?;
                layout.slot_bits().checked_mul(new_len >> height).ok_or(BuildError::SizeOverflow)?;
            }
        }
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
            let mut merged = Vec::with_capacity(left.len() + sorted.len());
            let (mut i, mut j) = (0, 0);
            while i < left.len() && j < sorted.len() {
                self.work.key_comparisons += 1;
                // All left positions precede all right positions, resolving equal keys.
                if self.keys[left[i]] <= self.keys[sorted[j]] {
                    merged.push(left[i]);
                    i += 1;
                } else {
                    merged.push(sorted[j]);
                    j += 1;
                }
            }
            merged.extend_from_slice(&left[i..]);
            merged.extend_from_slice(&sorted[j..]);
            self.work.merged_records += merged.len();
            sorted = merged;
            height += 1;
            self.ensure_height(height);
            let start = self.keys.len() - sorted.len();
            let interval = start >> height;
            let max_level = (height as u32).trailing_zeros();
            if self.planes[height].is_empty() {
                for level in 0..=max_level {
                    self.planes[height].push(RankPlane::new(
                        RankLayout::new(sorted.len(), 1u32 << level).expect("prechecked layout")));
                }
            }
            for level in 0..=max_level {
                let jump = 1u32 << level;
                let target_height = height - jump as usize;
                if target_height != 0 {
                    let children = self.planes[target_height].first().expect("closed descendants");
                    assert!(children.intervals() >= ((interval + 1) << jump));
                }
                let plane = &mut self.planes[height][level as usize];
                assert_eq!(plane.intervals(), interval);
                let labels: Vec<u64> = sorted.iter()
                    .map(|&position| ((position - start) >> target_height) as u64).collect();
                self.work.projected_labels += labels.len();
                let rank_work = plane.push_owned(labels)?;
                self.work.add_rank(rank_work);
            }
            let mut starts = vec![0];
            for rank in 1..sorted.len() {
                self.work.group_key_comparisons += 1;
                if self.keys[sorted[rank - 1]] != self.keys[sorted[rank]] {
                    starts.push(rank);
                }
            }
            self.work.group_boundaries += starts.len();
            assert_eq!(self.groups[height].len(), interval);
            // Every index is increasing and lies in an already allocated position run.
            let (groups, select_work) = SelectIndex::new_owned(sorted.len(), starts).expect("valid in-memory group starts");
            self.work.select_body_steps += select_work.steps;
            self.work.select_zeroed_words += select_work.zeroed_words;
            self.groups[height].push(groups);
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
        } else if interval >= self.planes.get(height as usize)?.first()?.intervals() {
            return None;
        }
        let mut jumps = 0;
        while height != target {
            let level = height.trailing_zeros().min((height - target).ilog2());
            let plane = self.planes.get(height as usize)?.get(level as usize)?;
            let (symbol, next_rank) = plane.query(interval, rank)?;
            let span = 1u32 << level;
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
