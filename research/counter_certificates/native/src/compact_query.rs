use super::*;
use crate::{CompactBirth, CompactClaim, CompactGroupCertificate, CompactHistoryProof, CompactQueryProof,
    CompactSummaryProof, CompactTailProof, SharedExtensionProof, SharedIntervalProof, SharedSourceProof,
    SharedStep, SmallCatalogOpening, range_cover, shared_leaf};
use crate::segments::Positions;

fn prefix<'a>(positions: Positions<'a>, count: usize, work: &mut CompactQueryWork) -> Positions<'a> {
    let positions = positions.prefix(count);
    work.maximum_position_search = work.maximum_position_search.max(positions.len());
    let before = positions.partition_point(|&position| { work.position_comparisons += 1; position < count });
    positions.prefix(before)
}
fn within<'a>(positions: Positions<'a>, interval: Interval, work: &mut CompactQueryWork) -> Result<Positions<'a>, ArchiveError> {
    let end = interval.end().ok_or(ArchiveError::InvalidInterval)?;
    work.maximum_position_search = work.maximum_position_search.max(positions.len());
    let lo = positions.partition_point(|&position| { work.position_comparisons += 1; position < interval.start });
    let hi = positions.partition_point(|&position| { work.position_comparisons += 1; position < end });
    Ok(positions.range(lo, hi))
}

impl CompactArchive {
    fn event(&self, position: usize, work: &mut CompactQueryWork) -> Result<Event, ArchiveError> {
        work.source_event_reads += 1;
        self.events.get(position).copied().ok_or(ArchiveError::InvalidInterval)
    }
    pub(super) fn root(&self, interval: Interval, work: &mut CompactQueryWork) -> Result<Hash, ArchiveError> {
        if interval.end().is_none_or(|end| end > self.len()) { return Err(ArchiveError::InvalidInterval); }
        if interval.height == 0 {
            let event = self.event(interval.start, work)?; work.outer_recomputed_hashes += 1;
            return shared_leaf(self.context.chronology(), interval.start, event).ok_or(ArchiveError::Invariant);
        }
        let node = self.node(interval)?;
        match node.kind() {
            SINGLE | PAIR => self.terminals.get(node.index()).copied().ok_or(ArchiveError::Invariant),
            SMALL => self.small.get(node.index()).map(|node| node.root).ok_or(ArchiveError::Invariant),
            LARGE => self.large.get(node.index()).map(|node| node.root).ok_or(ArchiveError::Invariant),
            _ => Err(ArchiveError::Invariant),
        }
    }
    fn children(&self, interval: Interval, work: &mut CompactQueryWork) -> Result<[Hash; 2], ArchiveError> {
        let (left, right) = interval.children().ok_or(ArchiveError::InvalidInterval)?;
        Ok([self.root(left, work)?, self.root(right, work)?])
    }
    fn header(&self, interval: Interval, index: usize, work: &mut CompactQueryWork) -> Result<CompactHeader, ArchiveError> {
        let node = self.large.get(index).ok_or(ArchiveError::Invariant)?;
        let batch = node.batch.root(self.context, interval, &self.events, work)?;
        Ok(CompactHeader { distinct: node.distinct, seed: node.seed, counters: node.counters.root(), births: node.batch.entries.len(), batch })
    }
    pub(super) fn large_opening(&self, interval: Interval, work: &mut CompactQueryWork) -> Result<CompactLargeOpening, ArchiveError> {
        let node = self.node(interval)?; if node.kind() != LARGE { return Err(ArchiveError::Invariant); }
        Ok(CompactLargeOpening { header: self.header(interval, node.index(), work)?, children: self.children(interval, work)? })
    }
    pub(super) fn small_opening(&self, interval: Interval, work: &mut CompactQueryWork) -> Result<SmallCatalogOpening, ArchiveError> {
        let reference = self.node(interval)?; if reference.kind() != SMALL { return Err(ArchiveError::Invariant); }
        let node = self.small[reference.index()]; let end = interval.end().ok_or(ArchiveError::InvalidInterval)?;
        let mut entries = Vec::with_capacity(node.count); work.small_catalogs += 1;
        for index in node.start..node.start + node.count {
            let stored = self.small_entries[index];
            let (key, positions) = self.directory.at(stored.posting).ok_or(ArchiveError::Invariant)?;
            let positions = within(prefix(positions, end, work), interval, work)?;
            let last = *positions.last().ok_or(ArchiveError::Invariant)?;
            let event = self.event(last, work)?; if event.key != key { return Err(ArchiveError::Invariant); }
            entries.push(SmallCatalogEntry { key, group: Group { count: positions.len(), first: positions[0], last, hash: stored.hash }, last_record: event.record });
        }
        Ok(SmallCatalogOpening { entries, children: self.children(interval, work)? })
    }
    pub(super) fn label(&self, interval: Interval, work: &mut CompactQueryWork) -> Result<SharedLabel, ArchiveError> {
        let node = self.node(interval)?;
        Ok(match node.kind() {
            SINGLE => SharedLabel::SingleKey(self.event(interval.start, work)?.key),
            PAIR => SharedLabel::Indexed([0; 32]),
            SMALL => SharedLabel::Indexed(self.small[node.index()].header),
            LARGE => { let header = self.header(interval, node.index(), work)?; work.outer_recomputed_hashes += 1;
                SharedLabel::Indexed(header.hash(self.context, interval)) },
            _ => return Err(ArchiveError::Invariant),
        })
    }
    fn path(&self, mut interval: Interval, ancestor: Interval, work: &mut CompactQueryWork) -> Result<Vec<SharedStep>, ArchiveError> {
        if !ancestor.contains(interval) { return Err(ArchiveError::InvalidInterval); }
        let mut path = Vec::new();
        while interval != ancestor {
            let size = 1usize.checked_shl(interval.height).ok_or(ArchiveError::InvalidInterval)?;
            let sibling = self.root(Interval { start: interval.start ^ size, height: interval.height }, work)?;
            let height = interval.height.checked_add(1).ok_or(ArchiveError::InvalidInterval)?;
            let parent_size = 1usize.checked_shl(height).ok_or(ArchiveError::InvalidInterval)?;
            interval = Interval { start: interval.start & !(parent_size - 1), height };
            path.push(SharedStep { label: self.label(interval, work)?, sibling });
        }
        Ok(path)
    }
    fn roots(&self, count: usize, work: &mut CompactQueryWork) -> Result<Vec<Hash>, ArchiveError> {
        self.checkpoint(count)?; self.cover(count).into_iter().map(|interval| self.root(interval, work)).collect()
    }
    fn positions(&self, count: usize, key: &Hash, work: &mut CompactQueryWork) -> Result<Positions<'_>, ArchiveError> {
        self.checkpoint(count)?;
        if count == 0 { return Ok(Positions::empty()); }
        let (positions, bits) = self.directory.get(key); work.directory_bits += bits;
        Ok(prefix(positions, count, work))
    }
    fn occurrences(&self, positions: Positions<'_>, key: &Hash, work: &mut CompactQueryWork) -> Result<Vec<Occurrence>, ArchiveError> {
        let mut result = Vec::with_capacity(positions.len());
        for &position in positions.iter() {
            let event = self.event(position, work)?; if event.key != *key { return Err(ArchiveError::Invariant); }
            result.push(Occurrence { position, record: event.record });
        }
        work.output += result.len(); Ok(result)
    }
    fn claim(&self, interval: Interval, key: &Hash, positions: Positions<'_>, work: &mut CompactQueryWork) -> Result<CompactClaim, ArchiveError> {
        let last = *positions.last().ok_or(ArchiveError::Invariant)?;
        let geometry = Group { count: positions.len(), first: positions[0], last, hash: [0; 32] };
        let birth = geometry.birth().ok_or(ArchiveError::Invariant)?;
        let (group, last_record, witness) = if birth.height == 0 {
            let event = self.event(birth.start, work)?; if event.key != *key { return Err(ArchiveError::Invariant); }
            let group = singleton_group(&self.context.chronology().binding(), key, Occurrence { position: birth.start, record: event.record })?;
            work.outer_recomputed_hashes += 1; (group, event.record, CompactBirth::Leaf)
        } else {
            let reference = self.node(birth)?;
            match reference.kind() {
                SINGLE => {
                    let end = birth.end().ok_or(ArchiveError::Invariant)?;
                    if geometry.count != end - birth.start || geometry.first != birth.start || geometry.last != end - 1
                        || self.event(birth.start, work)?.key != *key { return Err(ArchiveError::Invariant); }
                    let group = Group { hash: self.terminals[reference.index()], ..geometry };
                    let last = self.event(group.last, work)?; if last.key != *key { return Err(ArchiveError::Invariant); }
                    let witness = CompactBirth::Dense { children: self.children(birth, work)?,
                        last_path: self.path(Interval { start: group.last, height: 0 }, birth, work)? };
                    (group, last.record, witness)
                }
                SMALL => {
                    let opening = self.small_opening(birth, work)?;
                    let entry = *opening.entries.iter().find(|entry| entry.key == *key).ok_or(ArchiveError::Invariant)?;
                    (entry.group, entry.last_record, CompactBirth::Small(opening))
                }
                LARGE => {
                    let node = &self.large[reference.index()];
                    let index = node.batch.find(&self.events, key, work)?;
                    let entry = node.batch.entry(&self.events, index, work)?;
                    let batch = node.batch.prove(self.context, birth, &self.events, index, work)?;
                    if birth == interval {
                        if (entry.group.count, entry.group.first, entry.group.last) != (geometry.count, geometry.first, geometry.last) { return Err(ArchiveError::Invariant); }
                        return Ok(CompactClaim { group: entry.group, last_record: entry.last_record, certificate: CompactGroupCertificate::Local(batch) });
                    }
                    (entry.group, entry.last_record, CompactBirth::Large { opening: self.large_opening(birth, work)?, batch })
                }
                _ => return Err(ArchiveError::Invariant),
            }
        };
        if (group.count, group.first, group.last) != (geometry.count, geometry.first, geometry.last) { return Err(ArchiveError::Invariant); }
        Ok(CompactClaim { group, last_record, certificate: CompactGroupCertificate::Remote { birth: witness, path: self.path(birth, interval, work)? } })
    }
    fn query_node(&self, interval: Interval, key: &Hash, positions: Positions<'_>, history: bool, work: &mut CompactQueryWork) -> Result<CompactQueryProof, ArchiveError> {
        work.visited += 1;
        if interval.height == 0 {
            let event = self.event(interval.start, work)?;
            work.output += usize::from(history && event.key == *key);
            return Ok(CompactQueryProof::Leaf(event));
        }
        let reference = self.node(interval)?;
        match reference.kind() {
            SINGLE => {
                let sole = self.event(interval.start, work)?.key;
                let end = interval.end().ok_or(ArchiveError::Invariant)?;
                let (occurrences, latest) = if sole == *key {
                    if positions.len() != end - interval.start { return Err(ArchiveError::Invariant); }
                    if history { (Some(self.occurrences(positions, key, work)?), None) }
                    else { (None, Some(CompactTailProof { record: self.event(end - 1, work)?.record,
                        path: self.path(Interval { start: end - 1, height: 0 }, interval, work)? })) }
                } else {
                    if !positions.is_empty() { return Err(ArchiveError::Invariant); } (None, None)
                };
                Ok(CompactQueryProof::Dense { key: sole, children: self.children(interval, work)?, occurrences, latest })
            }
            PAIR => {
                if interval.height != 1 { return Err(ArchiveError::Invariant); }
                let events = [self.event(interval.start, work)?, self.event(interval.start + 1, work)?];
                if events[0].key == events[1].key { return Err(ArchiveError::Invariant); }
                if history { work.output += events.iter().filter(|event| event.key == *key).count(); }
                Ok(CompactQueryProof::Pair(events))
            }
            SMALL => {
                let opening = self.small_opening(interval, work)?;
                if opening.entries.iter().find(|entry| entry.key == *key).map_or(0, |entry| entry.group.count) != positions.len() { return Err(ArchiveError::Invariant); }
                let occurrences = if history { Some(self.occurrences(positions, key, work)?) } else { None };
                Ok(CompactQueryProof::Small { opening, occurrences })
            }
            LARGE => {
                let opening = self.large_opening(interval, work)?;
                let bucket = opening.header.seed.bucket(key, opening.header.counters.counters().ok_or(ArchiveError::Invariant)?).ok_or(ArchiveError::Invariant)?;
                let (value, counter) = self.large[reference.index()].counters.open_counter(bucket)?;
                work.counter_openings += 1;
                if value == 0 {
                    if !positions.is_empty() { return Err(ArchiveError::Invariant); }
                    Ok(CompactQueryProof::Zero { opening, counter })
                } else if value == positions.len() {
                    let claim = self.claim(interval, key, positions, work)?; work.groups += 1;
                    let occurrences = if history { Some(self.occurrences(positions, key, work)?) } else { None };
                    Ok(CompactQueryProof::Group { opening, counter, claim, occurrences })
                } else {
                    if value < positions.len() { return Err(ArchiveError::Invariant); }
                    let (a, b) = interval.children().ok_or(ArchiveError::Invariant)?;
                    work.maximum_position_search = work.maximum_position_search.max(positions.len());
                    let split = positions.partition_point(|&position| { work.position_comparisons += 1; position < b.start });
                    let left = self.query_node(a, key, positions.range(0, split), history, work)?;
                    let right = self.query_node(b, key, positions.range(split, positions.len()), history, work)?;
                    work.splits += 1; work.outer_recomputed_hashes += 1;
                    Ok(CompactQueryProof::Split { header: opening.header.hash(self.context, interval), left: Box::new(left), right: Box::new(right) })
                }
            }
            _ => Err(ArchiveError::Invariant),
        }
    }
    fn query_roots(&self, count: usize, key: &Hash, history: bool, work: &mut CompactQueryWork) -> Result<Vec<CompactQueryProof>, ArchiveError> {
        let positions = self.positions(count, key, work)?; let mut roots = Vec::new();
        for interval in self.cover(count) {
            let part = within(positions, interval, work)?;
            roots.push(self.query_node(interval, key, part, history, work)?);
        }
        Ok(roots)
    }
    pub fn prove_history(&self, count: usize, key: &Hash) -> Result<(CompactHistoryProof, CompactQueryWork), ArchiveError> {
        let mut work = CompactQueryWork::default(); let roots = self.query_roots(count, key, true, &mut work)?;
        Ok((CompactHistoryProof { roots }, work))
    }
    pub fn prove_summary(&self, count: usize, key: &Hash) -> Result<(CompactSummaryProof, CompactQueryWork), ArchiveError> {
        let mut work = CompactQueryWork::default(); let roots = self.query_roots(count, key, false, &mut work)?;
        Ok((CompactSummaryProof { roots }, work))
    }
    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(CompactSummaryProof, CompactQueryWork), ArchiveError> {
        if start > count { return Err(ArchiveError::OutsideHistory); }
        let mut work = CompactQueryWork::default();
        if self.positions(count, key, &mut work)?.last().is_some_and(|&last| last >= start) { return Err(ArchiveError::NotAbsent); }
        let roots = self.query_roots(count, key, false, &mut work)?;
        Ok((CompactSummaryProof { roots }, work))
    }
    pub fn prove_source(&self, count: usize, position: usize) -> Result<(SharedSourceProof, CompactQueryWork), ArchiveError> {
        self.checkpoint(count)?; if position >= count { return Err(ArchiveError::InvalidInterval); }
        let mut work = CompactQueryWork::default(); let event = self.event(position, &mut work)?;
        let target = Interval { start: position, height: 0 };
        let ancestor = self.cover(count).into_iter().find(|interval| interval.contains(target)).ok_or(ArchiveError::Invariant)?;
        let inclusion = SharedIntervalProof { roots: self.roots(count, &mut work)?, path: self.path(target, ancestor, &mut work)? };
        Ok((SharedSourceProof { event, inclusion }, work))
    }
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<(SharedExtensionProof, CompactQueryWork), ArchiveError> {
        self.checkpoint(old)?; self.checkpoint(new)?;
        let suffix = self.schedule.map_or_else(|| range_cover(old, new), |timing| timing.range(old, new, new)).ok_or(ArchiveError::InvalidInterval)?;
        let mut work = CompactQueryWork::default(); let old_roots = self.roots(old, &mut work)?;
        let suffix_roots = suffix.iter().map(|&interval| self.root(interval, &mut work)).collect::<Result<_, _>>()?;
        let mut stack = Vec::new(); let mut merge_labels = Vec::new();
        for interval in self.cover(old).into_iter().chain(suffix) {
            stack.push(interval);
            while stack.len() >= 2 {
                let len = stack.len(); let Some(parent) = crate::chronology::parent(stack[len - 2], stack[len - 1]) else { break; };
                if self.schedule.is_some_and(|timing| !timing.ready(parent, new)) { break; }
                merge_labels.push(self.label(parent, &mut work)?); stack.truncate(len - 2); stack.push(parent);
            }
        }
        Ok((SharedExtensionProof { old_roots, suffix_roots, merge_labels }, work))
    }
    /// Exactly the Large nodes whose inputs closed at this source count, in
    /// increasing height. This is an eager transcript, not a deferred one.
    pub fn seed_transcript(&self, count: usize) -> Result<Vec<BucketSeed>, ArchiveError> {
        if self.schedule.is_some() { return Err(ArchiveError::Invariant); }
        self.checkpoint(count)?; let mut result = Vec::new(); if count == 0 { return Ok(result); }
        for height in 1..=count.trailing_zeros() {
            let interval = Interval { start: count - (1usize << height), height };
            let reference = self.node(interval)?;
            if reference.kind() == LARGE { result.push(self.large[reference.index()].seed); }
        }
        Ok(result)
    }
}
