use super::*;
use crate::{PerfectBirth, PerfectClaim, PerfectGroupCertificate, PerfectHistoryProof, PerfectQueryProof,
    PerfectSummaryProof, PerfectTailProof, PerfectOccupant, SharedExtensionProof, SharedIntervalProof, SharedSourceProof,
    SharedStep, SmallCatalogOpening, range_cover, shared_leaf};
use crate::segments::Positions;

fn prefix<'a>(positions: Positions<'a>, count: usize, work: &mut PerfectQueryWork) -> Positions<'a> {
    let positions = positions.prefix(count);
    work.maximum_position_search = work.maximum_position_search.max(positions.len());
    let before = positions.partition_point(|&position| { work.position_comparisons += 1; position < count });
    positions.prefix(before)
}
fn within<'a>(positions: Positions<'a>, interval: Interval, work: &mut PerfectQueryWork) -> Result<Positions<'a>, PerfectArchiveError> {
    let end = interval.end().ok_or(PerfectArchiveError::InvalidInterval)?;
    work.maximum_position_search = work.maximum_position_search.max(positions.len());
    let lo = positions.partition_point(|&position| { work.position_comparisons += 1; position < interval.start });
    let hi = positions.partition_point(|&position| { work.position_comparisons += 1; position < end });
    Ok(positions.range(lo, hi))
}

impl PerfectArchive {
    fn event(&self, position: usize, work: &mut PerfectQueryWork) -> Result<Event, PerfectArchiveError> {
        work.source_event_reads += 1;
        self.events.get(position).copied().ok_or(PerfectArchiveError::InvalidInterval)
    }
    pub(super) fn root(&self, interval: Interval, work: &mut PerfectQueryWork) -> Result<Hash, PerfectArchiveError> {
        // Private publication lookup may read the newly ingested leaf. Every
        // public proof entry point first validates its published checkpoint.
        if interval.end().is_none_or(|end| end > self.events.len()) { return Err(PerfectArchiveError::InvalidInterval); }
        if interval.height == 0 {
            let event = self.event(interval.start, work)?; work.outer_recomputed_hashes += 1;
            return shared_leaf(self.context.chronology(), interval.start, event).ok_or(PerfectArchiveError::Invariant);
        }
        let node = self.node(interval)?;
        match node.kind() {
            SINGLE | PAIR => self.terminals.get(node.index()).copied().ok_or(PerfectArchiveError::Invariant),
            SMALL => self.small.get(node.index()).map(|node| node.root).ok_or(PerfectArchiveError::Invariant),
            LARGE => self.large.get(node.index()).map(|node| node.root).ok_or(PerfectArchiveError::Invariant),
            _ => Err(PerfectArchiveError::Invariant),
        }
    }
    fn children(&self, interval: Interval, work: &mut PerfectQueryWork) -> Result<[Hash; 2], PerfectArchiveError> {
        let (left, right) = interval.children().ok_or(PerfectArchiveError::InvalidInterval)?;
        Ok([self.root(left, work)?, self.root(right, work)?])
    }
    fn header(&self, interval: Interval, index: usize, work: &mut PerfectQueryWork) -> Result<PerfectHeader, PerfectArchiveError> {
        let node = self.large.get(index).ok_or(PerfectArchiveError::Invariant)?;
        let batch = node.batch.root(self.context, interval, &self.events, work)?;
        Ok(PerfectHeader { slots: node.table.root(), births: node.batch.entries.len(), batch })
    }
    pub(super) fn large_opening(&self, interval: Interval, work: &mut PerfectQueryWork) -> Result<PerfectLargeOpening, PerfectArchiveError> {
        let node = self.node(interval)?; if node.kind() != LARGE { return Err(PerfectArchiveError::Invariant); }
        Ok(PerfectLargeOpening { header: self.header(interval, node.index(), work)?, children: self.children(interval, work)? })
    }
    pub(super) fn small_opening(&self, interval: Interval, work: &mut PerfectQueryWork) -> Result<SmallCatalogOpening, PerfectArchiveError> {
        let reference = self.node(interval)?; if reference.kind() != SMALL { return Err(PerfectArchiveError::Invariant); }
        let node = self.small[reference.index()]; let end = interval.end().ok_or(PerfectArchiveError::InvalidInterval)?;
        let mut entries = Vec::with_capacity(node.count); work.small_catalogs += 1;
        for index in node.start..node.start + node.count {
            let stored = self.small_entries[index];
            let (key, positions) = self.directory.at(stored.posting).ok_or(PerfectArchiveError::Invariant)?;
            let positions = within(prefix(positions, end, work), interval, work)?;
            let last = *positions.last().ok_or(PerfectArchiveError::Invariant)?;
            let event = self.event(last, work)?; if event.key != key { return Err(PerfectArchiveError::Invariant); }
            entries.push(SmallCatalogEntry { key, group: Group { count: positions.len(), first: positions[0], last, hash: stored.hash }, last_record: event.record });
        }
        Ok(SmallCatalogOpening { entries, children: self.children(interval, work)? })
    }
    pub(super) fn label(&self, interval: Interval, work: &mut PerfectQueryWork) -> Result<SharedLabel, PerfectArchiveError> {
        let node = self.node(interval)?;
        Ok(match node.kind() {
            SINGLE => SharedLabel::SingleKey(self.event(interval.start, work)?.key),
            PAIR => SharedLabel::Indexed([0; 32]),
            SMALL => SharedLabel::Indexed(self.small[node.index()].header),
            LARGE => SharedLabel::Indexed(self.large[node.index()].header),
            _ => return Err(PerfectArchiveError::Invariant),
        })
    }
    fn path(&self, mut interval: Interval, ancestor: Interval, work: &mut PerfectQueryWork) -> Result<Vec<SharedStep>, PerfectArchiveError> {
        if !ancestor.contains(interval) { return Err(PerfectArchiveError::InvalidInterval); }
        let mut path = Vec::new();
        while interval != ancestor {
            let size = 1usize.checked_shl(interval.height).ok_or(PerfectArchiveError::InvalidInterval)?;
            let sibling = self.root(Interval { start: interval.start ^ size, height: interval.height }, work)?;
            let height = interval.height.checked_add(1).ok_or(PerfectArchiveError::InvalidInterval)?;
            let parent_size = 1usize.checked_shl(height).ok_or(PerfectArchiveError::InvalidInterval)?;
            interval = Interval { start: interval.start & !(parent_size - 1), height };
            path.push(SharedStep { label: self.label(interval, work)?, sibling });
        }
        Ok(path)
    }
    fn roots(&self, count: usize, work: &mut PerfectQueryWork) -> Result<Vec<Hash>, PerfectArchiveError> {
        self.checkpoint(count)?; self.cover(count).into_iter().map(|interval| self.root(interval, work)).collect()
    }
    fn positions(&self, count: usize, key: &Hash, work: &mut PerfectQueryWork) -> Result<Positions<'_>, PerfectArchiveError> {
        self.checkpoint(count)?;
        if count == 0 { return Ok(Positions::empty()); }
        let (positions, bits) = self.directory.get(key); work.directory_bits += bits;
        Ok(prefix(positions, count, work))
    }
    fn occurrences(&self, positions: Positions<'_>, key: &Hash, work: &mut PerfectQueryWork) -> Result<Vec<Occurrence>, PerfectArchiveError> {
        let mut result = Vec::with_capacity(positions.len());
        for &position in positions.iter() {
            let event = self.event(position, work)?; if event.key != *key { return Err(PerfectArchiveError::Invariant); }
            result.push(Occurrence { position, record: event.record });
        }
        work.output += result.len(); Ok(result)
    }
    fn claim(&self, interval: Interval, key: &Hash, positions: Positions<'_>, work: &mut PerfectQueryWork) -> Result<PerfectClaim, PerfectArchiveError> {
        let last = *positions.last().ok_or(PerfectArchiveError::Invariant)?;
        let geometry = Group { count: positions.len(), first: positions[0], last, hash: [0; 32] };
        let birth = geometry.birth().ok_or(PerfectArchiveError::Invariant)?;
        let (group, last_record, witness) = if birth.height == 0 {
            let event = self.event(birth.start, work)?; if event.key != *key { return Err(PerfectArchiveError::Invariant); }
            let group = singleton_group(&self.context.chronology().binding(), key, Occurrence { position: birth.start, record: event.record })?;
            work.outer_recomputed_hashes += 1; (group, event.record, PerfectBirth::Leaf)
        } else {
            let reference = self.node(birth)?;
            match reference.kind() {
                SINGLE => {
                    let end = birth.end().ok_or(PerfectArchiveError::Invariant)?;
                    if geometry.count != end - birth.start || geometry.first != birth.start || geometry.last != end - 1
                        || self.event(birth.start, work)?.key != *key { return Err(PerfectArchiveError::Invariant); }
                    let group = Group { hash: self.terminals[reference.index()], ..geometry };
                    let last = self.event(group.last, work)?; if last.key != *key { return Err(PerfectArchiveError::Invariant); }
                    let witness = PerfectBirth::Dense { children: self.children(birth, work)?,
                        last_path: self.path(Interval { start: group.last, height: 0 }, birth, work)? };
                    (group, last.record, witness)
                }
                SMALL => {
                    let opening = self.small_opening(birth, work)?;
                    let entry = *opening.entries.iter().find(|entry| entry.key == *key).ok_or(PerfectArchiveError::Invariant)?;
                    (entry.group, entry.last_record, PerfectBirth::Small(opening))
                }
                LARGE => {
                    let node = &self.large[reference.index()];
                    let index = node.batch.find(&self.events, key, work)?;
                    let entry = node.batch.entry(&self.events, index, work)?;
                    let batch = node.batch.prove(self.context, birth, &self.events, index, work)?;
                    if birth == interval {
                        if (entry.group.count, entry.group.first, entry.group.last) != (geometry.count, geometry.first, geometry.last) { return Err(PerfectArchiveError::Invariant); }
                        return Ok(PerfectClaim { group: entry.group, last_record: entry.last_record, certificate: PerfectGroupCertificate::Local(batch) });
                    }
                    (entry.group, entry.last_record, PerfectBirth::Large { opening: self.large_opening(birth, work)?, batch })
                }
                _ => return Err(PerfectArchiveError::Invariant),
            }
        };
        if (group.count, group.first, group.last) != (geometry.count, geometry.first, geometry.last) { return Err(PerfectArchiveError::Invariant); }
        Ok(PerfectClaim { group, last_record, certificate: PerfectGroupCertificate::Remote { birth: witness, path: self.path(birth, interval, work)? } })
    }
    fn query_node(&self, interval: Interval, key: &Hash, positions: Positions<'_>, history: bool, work: &mut PerfectQueryWork) -> Result<PerfectQueryProof, PerfectArchiveError> {
        work.visited += 1;
        if interval.height == 0 {
            let event = self.event(interval.start, work)?;
            work.output += usize::from(history && event.key == *key);
            return Ok(PerfectQueryProof::Leaf(event));
        }
        let reference = self.node(interval)?;
        match reference.kind() {
            SINGLE => {
                let sole = self.event(interval.start, work)?.key;
                let end = interval.end().ok_or(PerfectArchiveError::Invariant)?;
                let (occurrences, latest) = if sole == *key {
                    if positions.len() != end - interval.start { return Err(PerfectArchiveError::Invariant); }
                    if history { (Some(self.occurrences(positions, key, work)?), None) }
                    else { (None, Some(PerfectTailProof { record: self.event(end - 1, work)?.record,
                        path: self.path(Interval { start: end - 1, height: 0 }, interval, work)? })) }
                } else {
                    if !positions.is_empty() { return Err(PerfectArchiveError::Invariant); } (None, None)
                };
                Ok(PerfectQueryProof::Dense { key: sole, children: self.children(interval, work)?, occurrences, latest })
            }
            PAIR => {
                if interval.height != 1 { return Err(PerfectArchiveError::Invariant); }
                let events = [self.event(interval.start, work)?, self.event(interval.start + 1, work)?];
                if events[0].key == events[1].key { return Err(PerfectArchiveError::Invariant); }
                if history { work.output += events.iter().filter(|event| event.key == *key).count(); }
                Ok(PerfectQueryProof::Pair(events))
            }
            SMALL => {
                let opening = self.small_opening(interval, work)?;
                if opening.entries.iter().find(|entry| entry.key == *key).map_or(0, |entry| entry.group.count) != positions.len() { return Err(PerfectArchiveError::Invariant); }
                let occurrences = if history { Some(self.occurrences(positions, key, work)?) } else { None };
                Ok(PerfectQueryProof::Small { opening, occurrences })
            }
            LARGE => {
                let opening = self.large_opening(interval, work)?;
                let node = &self.large[reference.index()];
                let slot = node.table.open(key)?; work.key_hashes += 1; work.counter_openings += 3;
                if slot.count == 0 {
                    if !positions.is_empty() { return Err(PerfectArchiveError::Invariant); }
                    Ok(PerfectQueryProof::Zero { opening, slot })
                } else if !positions.is_empty() {
                    if slot.count != positions.len() { return Err(PerfectArchiveError::Invariant); }
                    let claim = self.claim(interval, key, positions, work)?; work.groups += 1;
                    let occurrences = if history { Some(self.occurrences(positions, key, work)?) } else { None };
                    Ok(PerfectQueryProof::Group { opening, slot, claim, occurrences })
                } else {
                    work.key_hashes += 1;
                    let ordinal = node.table.ordinal(key).ok_or(PerfectArchiveError::Invariant)?;
                    let (owner, inverse_work) = node.inverse.invert(ordinal, |i| {
                        let position = interval.start.checked_add(node.representatives.select(i)?)?;
                        let event = self.events.get(position)?;
                        work.source_event_reads += 1; work.key_hashes += 1;
                        node.table.ordinal(&event.key)
                    }).ok_or(PerfectArchiveError::Invariant)?;
                    work.inverse_forward_calls += inverse_work.forward_evaluations;
                    work.inverse_mark_reads += inverse_work.mark_reads; work.inverse_shortcut_reads += inverse_work.shortcut_reads;
                    let position = interval.start.checked_add(node.representatives.select(owner).ok_or(PerfectArchiveError::Invariant)?)
                        .ok_or(PerfectArchiveError::SizeOverflow)?;
                    let event = self.event(position, work)?;
                    if event.key == *key { return Err(PerfectArchiveError::Invariant); }
                    let owner_slot = node.table.open(&event.key)?; work.key_hashes += 1; work.counter_openings += 3;
                    let path = self.path(Interval { start: position, height: 0 }, interval, work)?;
                    work.collisions += 1;
                    Ok(PerfectQueryProof::Collision { opening, slot, occupant: PerfectOccupant { position, event, path, slot: owner_slot } })
                }
            }
            _ => Err(PerfectArchiveError::Invariant),
        }
    }
    fn query_roots(&self, count: usize, key: &Hash, history: bool, work: &mut PerfectQueryWork) -> Result<Vec<PerfectQueryProof>, PerfectArchiveError> {
        let positions = self.positions(count, key, work)?; let mut roots = Vec::new();
        for interval in self.cover(count) {
            let part = within(positions, interval, work)?;
            roots.push(self.query_node(interval, key, part, history, work)?);
        }
        Ok(roots)
    }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(PerfectHistoryProof, PerfectQueryWork), PerfectArchiveError> {
        let mut work = PerfectQueryWork::default(); let roots = self.query_roots(count, key, true, &mut work)?;
        Ok((PerfectHistoryProof { roots }, work))
    }
    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(PerfectSummaryProof, PerfectQueryWork), PerfectArchiveError> {
        let mut work = PerfectQueryWork::default(); let roots = self.query_roots(count, key, false, &mut work)?;
        Ok((PerfectSummaryProof { roots }, work))
    }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(PerfectSummaryProof, PerfectQueryWork), PerfectArchiveError> {
        if start > count { return Err(PerfectArchiveError::OutsideHistory); }
        let mut work = PerfectQueryWork::default();
        if self.positions(count, key, &mut work)?.last().is_some_and(|&last| last >= start) { return Err(PerfectArchiveError::NotAbsent); }
        let roots = self.query_roots(count, key, false, &mut work)?;
        Ok((PerfectSummaryProof { roots }, work))
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<(SharedSourceProof, PerfectQueryWork), PerfectArchiveError> {
        self.checkpoint(count)?; if position >= count { return Err(PerfectArchiveError::InvalidInterval); }
        let mut work = PerfectQueryWork::default(); let event = self.event(position, &mut work)?;
        let target = Interval { start: position, height: 0 };
        let ancestor = self.cover(count).into_iter().find(|interval| interval.contains(target)).ok_or(PerfectArchiveError::Invariant)?;
        let inclusion = SharedIntervalProof { roots: self.roots(count, &mut work)?, path: self.path(target, ancestor, &mut work)? };
        Ok((SharedSourceProof { event, inclusion }, work))
    }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<(SharedExtensionProof, PerfectQueryWork), PerfectArchiveError> {
        self.checkpoint(old)?; self.checkpoint(new)?;
        let suffix = self.schedule.map_or_else(|| range_cover(old, new), |s| s.range(old, new, new))
            .ok_or(PerfectArchiveError::InvalidInterval)?;
        let mut work = PerfectQueryWork::default(); let old_roots = self.roots(old, &mut work)?;
        let suffix_roots = suffix.iter().map(|&interval| self.root(interval, &mut work)).collect::<Result<_, _>>()?;
        let mut stack = Vec::new(); let mut merge_labels = Vec::new();
        for interval in self.cover(old).into_iter().chain(suffix) {
            stack.push(interval);
            while stack.len() >= 2 {
                let len = stack.len(); let Some(parent) = crate::chronology::parent(stack[len - 2], stack[len - 1]) else { break; };
                if self.schedule.is_some_and(|s| !s.ready(parent, new)) { break; }
                merge_labels.push(self.label(parent, &mut work)?); stack.truncate(len - 2); stack.push(parent);
            }
        }
        Ok((SharedExtensionProof { old_roots, suffix_roots, merge_labels }, work))
    }
    /// Exactly the Large nodes whose inputs closed at this source count, in
    /// increasing height. Only accepted seeds are retained; failed trials are
    /// counted in the work ledger. This is not a deferred release transcript.
    pub fn accepted_seed_transcript(&self, count: usize) -> Result<Vec<Hash>, PerfectArchiveError> {
        self.checkpoint(count)?; let mut result = Vec::new(); if count == 0 { return Ok(result); }
        for height in 1..=count.trailing_zeros() {
            let interval = Interval { start: count - (1usize << height), height };
            let reference = self.node(interval)?;
            if reference.kind() == LARGE { result.push(self.large[reference.index()].table.root().seed); }
        }
        Ok(result)
    }
}
