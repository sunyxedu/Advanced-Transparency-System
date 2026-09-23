use crate::{BuildError, BuildStats, RankLayout, RankPlane};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodedPosition {
    pub position: usize,
    pub jumps: u32,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RoutingWork {
    pub merged_records: usize,
    pub key_comparisons: usize,
    pub projected_labels: usize,
    pub rank: BuildStats,
}

impl RoutingWork {
    fn add_rank(&mut self, stats: BuildStats) {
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
    planes: Vec<Option<RankPlane>>,
    work: RoutingWork,
}

impl<K: Ord> Default for RoutingArchive<K> {
    fn default() -> Self { Self::new() }
}

impl<K: Ord> RoutingArchive<K> {
    pub fn new() -> Self {
        Self { keys: Vec::new(), cover: Vec::new(), planes: Vec::new(), work: RoutingWork::default() }
    }

    pub fn len(&self) -> usize { self.keys.len() }
    pub fn is_empty(&self) -> bool { self.keys.is_empty() }
    pub fn work(&self) -> RoutingWork { self.work }
    pub fn key(&self, position: usize) -> Option<&K> { self.keys.get(position) }

    pub fn routing_payload_bits(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::payload_bits).sum()
    }

    pub fn routing_heap_bytes(&self) -> usize {
        self.planes.iter().flatten().map(RankPlane::allocated_heap_bytes).sum()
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
        self.planes.resize_with(self.planes.len().max(height + 1), || None);
    }

    pub fn append(&mut self, key: K) -> Result<(), BuildError> {
        let position = self.keys.len();
        let new_len = position.checked_add(1).ok_or(BuildError::SizeOverflow)?;
        // Check new layout sizes before publishing the source key or consuming a cover.
        for height in 1..=new_len.trailing_zeros() {
            let jump = 1u32 << height.trailing_zeros();
            let layout = RankLayout::new(1usize << height, jump)?;
            layout.slot_bits().checked_mul(new_len >> height).ok_or(BuildError::SizeOverflow)?;
        }
        self.keys.push(key);
        let mut sorted = vec![position];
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
            let jump = 1u32 << (height as u32).trailing_zeros();
            let target_height = height - jump as usize;
            let start = self.keys.len() - sorted.len();
            let interval = start >> height;
            if target_height != 0 {
                let children = self.planes[target_height].as_ref().expect("closed descendants");
                assert!(children.intervals() >= ((interval + 1) << jump));
            }
            let plane = self.planes[height].get_or_insert_with(|| {
                RankPlane::new(RankLayout::new(sorted.len(), jump).expect("prechecked layout"))
            });
            assert_eq!(plane.intervals(), interval);
            let labels: Vec<u64> = sorted.iter()
                .map(|&position| ((position - start) >> target_height) as u64).collect();
            self.work.projected_labels += labels.len();
            let rank_work = plane.push(&labels)?;
            self.work.add_rank(rank_work);
        }
        Ok(())
    }

    pub fn decode(&self, mut height: u32, mut interval: usize, mut rank: usize) -> Option<DecodedPosition> {
        let mut jumps = 0;
        while height != 0 {
            let plane = self.planes.get(height as usize)?.as_ref()?;
            let (symbol, next_rank) = plane.query(interval, rank)?;
            let span = 1u32 << height.trailing_zeros();
            interval = interval.checked_mul(1usize.checked_shl(span)?)?.checked_add(symbol as usize)?;
            rank = next_rank;
            height -= span;
            jumps += 1;
        }
        (rank == 0 && interval < self.keys.len()).then_some(DecodedPosition { position: interval, jumps })
    }
}
