use crate::{ArchiveError, Checkpoint, ChronicleStep, EagerArchive, Event, Hash, Interval,
    Occurrence, branch_root, checkpoint, cover, singleton_group, verify_chronicle};

pub fn range_cover(mut start: usize, end: usize) -> Option<Vec<Interval>> {
    if start > end { return None; }
    let mut result = Vec::new();
    while start < end {
        let available = usize::BITS - 1 - (end - start).leading_zeros();
        let alignment = if start == 0 { usize::BITS - 1 } else { start.trailing_zeros() };
        let height = available.min(alignment);
        result.push(Interval { start, height });
        start += 1usize << height;
    }
    Some(result)
}

pub(crate) fn parent(left: Interval, right: Interval) -> Option<Interval> {
    if left.height != right.height { return None; }
    let result = Interval { start: left.start, height: left.height.checked_add(1)? };
    (result.children()? == (left, right)).then_some(result)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtensionProof {
    pub old_roots: Vec<Hash>,
    pub suffix_roots: Vec<Hash>,
    pub merge_headers: Vec<Hash>,
}

/// Checks chronological extension only. This does not certify counter or birth
/// semantics in newly supplied headers; full semantic replay remains necessary.
pub fn verify_extension(context: &Hash, old: Checkpoint, new: Checkpoint, proof: &ExtensionProof) -> bool {
    let Some(suffix) = range_cover(old.count, new.count) else { return false; };
    let prior = cover(old.count);
    if proof.old_roots.len() != prior.len() || proof.suffix_roots.len() != suffix.len()
        || checkpoint(context, old.count, &proof.old_roots) != Some(old) { return false; }
    let mut stack: Vec<(Interval, Hash)> = Vec::new();
    let mut headers = proof.merge_headers.iter();
    for (interval, &hash) in prior.into_iter().zip(&proof.old_roots).chain(suffix.into_iter().zip(&proof.suffix_roots)) {
        stack.push((interval, hash));
        while stack.len() >= 2 {
            let len = stack.len();
            let (a, left) = stack[len - 2];
            let (b, right) = stack[len - 1];
            let Some(interval) = parent(a, b) else { break; };
            let Some(&header) = headers.next() else { return false; };
            let root = branch_root(context, interval, header, [left, right]);
            stack.truncate(len - 2);
            stack.push((interval, root));
        }
    }
    if headers.next().is_some() { return false; }
    let final_cover = cover(new.count);
    if stack.len() != final_cover.len() || !stack.iter().zip(final_cover).all(|((actual, _), expected)| *actual == expected) { return false; }
    let roots: Vec<_> = stack.into_iter().map(|(_, hash)| hash).collect();
    checkpoint(context, new.count, &roots) == Some(new)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IntervalProof { pub roots: Vec<Hash>, pub path: Vec<ChronicleStep> }

pub fn verify_interval(context: &Hash, cp: Checkpoint, target: Interval, root: Hash, proof: &IntervalProof) -> bool {
    if checkpoint(context, cp.count, &proof.roots) != Some(cp) { return false; }
    let intervals = cover(cp.count);
    let Some((index, &ancestor)) = intervals.iter().enumerate().find(|(_, interval)| interval.contains(target)) else { return false; };
    verify_chronicle(context, target, ancestor, root, &proof.path) == Some(proof.roots[index])
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SourceProof { pub event: Event, pub inclusion: IntervalProof }

pub fn verify_source(context: &Hash, cp: Checkpoint, position: usize, proof: &SourceProof) -> Option<Event> {
    if position >= cp.count { return None; }
    let occurrence = Occurrence { position, record: proof.event.record };
    let group = singleton_group(context, &proof.event.key, occurrence).ok()?;
    verify_interval(context, cp, Interval { start: position, height: 0 }, group.hash, &proof.inclusion).then_some(proof.event)
}

impl EagerArchive {
    pub fn prove_extension(&self, old: usize, new: usize) -> Result<ExtensionProof, ArchiveError> {
        self.checkpoint(old)?;
        self.checkpoint(new)?;
        let suffix = self.range(old, new, new).ok_or(ArchiveError::InvalidInterval)?;
        let prior = self.intervals(old);
        let old_roots: Result<Vec<_>, _> = prior.iter().map(|&interval| self.root(interval)).collect();
        let suffix_roots: Result<Vec<_>, _> = suffix.iter().map(|&interval| self.root(interval)).collect();
        let mut stack = Vec::new();
        let mut merge_headers = Vec::new();
        for interval in prior.into_iter().chain(suffix) {
            stack.push(interval);
            while stack.len() >= 2 {
                let len = stack.len();
                let Some(interval) = parent(stack[len - 2], stack[len - 1]) else { break; };
                if !self.ready(interval, new) { break; }
                merge_headers.push(self.node(interval)?.header_hash);
                stack.truncate(len - 2);
                stack.push(interval);
            }
        }
        if stack != self.intervals(new) { return Err(ArchiveError::Invariant); }
        Ok(ExtensionProof { old_roots: old_roots?, suffix_roots: suffix_roots?, merge_headers })
    }

    pub fn prove_interval(&self, count: usize, target: Interval) -> Result<IntervalProof, ArchiveError> {
        self.checkpoint(count)?;
        let intervals = self.intervals(count);
        let ancestor = intervals.iter().copied().find(|&interval| interval.contains(target)).ok_or(ArchiveError::InvalidInterval)?;
        let roots: Result<Vec<_>, _> = intervals.into_iter().map(|interval| self.root(interval)).collect();
        Ok(IntervalProof { roots: roots?, path: self.chronicle_path(target, ancestor)? })
    }

    pub fn prove_source(&self, count: usize, position: usize) -> Result<SourceProof, ArchiveError> {
        let inclusion = self.prove_interval(count, Interval { start: position, height: 0 })?;
        let event = self.source_event(position).ok_or(ArchiveError::InvalidInterval)?;
        Ok(SourceProof { event, inclusion })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BucketSeed;
    use sha2::{Digest, Sha256};

    #[test]
    fn all_old_extensions_and_source_inclusions_match_checkpoints_and_reject_splicing() {
        let context = [118; 32];
        let mut archive = EagerArchive::new(context);
        let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
        let events: Vec<_> = (0..129usize).map(|i| Event { key: Sha256::digest((i % 7).to_be_bytes()).into(), record: Sha256::digest(i.to_be_bytes()).into() }).collect();
        for &source in &events {
            archive.append(source, |interval| BucketSeed { coefficients: [17, 31, 47, 1 << 127], offset: interval.start as u128 }).unwrap();
            checkpoints.push(archive.checkpoint(archive.len()).unwrap());
        }
        let mut extensions = 0;
        let mut inclusions = 0;
        for new in 0..=129 {
            for old in 0..=new {
                let proof = archive.prove_extension(old, new).unwrap();
                assert!(verify_extension(&context, checkpoints[old], checkpoints[new], &proof));
                let bits = (usize::BITS - new.leading_zeros()) as usize;
                assert!(proof.old_roots.len() <= bits && proof.suffix_roots.len() <= 2 * bits && proof.merge_headers.len() <= 3 * bits);
                if old != new { assert!(!verify_extension(&context, checkpoints[new], checkpoints[old], &proof)); }
                if !proof.old_roots.is_empty() {
                    let mut bad = proof.clone(); bad.old_roots[0][0] ^= 1;
                    assert!(!verify_extension(&context, checkpoints[old], checkpoints[new], &bad));
                }
                if !proof.suffix_roots.is_empty() {
                    let mut bad = proof.clone(); bad.suffix_roots[0][0] ^= 1;
                    assert!(!verify_extension(&context, checkpoints[old], checkpoints[new], &bad));
                }
                if !proof.merge_headers.is_empty() {
                    let mut bad = proof.clone(); bad.merge_headers[0][0] ^= 1;
                    assert!(!verify_extension(&context, checkpoints[old], checkpoints[new], &bad));
                    let mut bad = proof.clone(); bad.merge_headers.pop();
                    assert!(!verify_extension(&context, checkpoints[old], checkpoints[new], &bad));
                }
                let mut extra = proof.clone(); extra.merge_headers.push([0; 32]);
                assert!(!verify_extension(&context, checkpoints[old], checkpoints[new], &extra));
                extensions += 1;
            }
            for position in 0..new {
                let proof = archive.prove_source(new, position).unwrap();
                assert_eq!(verify_source(&context, checkpoints[new], position, &proof), Some(events[position]));
                let bits = (usize::BITS - new.leading_zeros()) as usize;
                assert!(proof.inclusion.roots.len() + proof.inclusion.path.len() <= 2 * bits);
                let mut changed = proof.clone(); changed.event.record[0] ^= 1;
                assert!(verify_source(&context, checkpoints[new], position, &changed).is_none());
                if position + 1 < new { assert!(verify_source(&context, checkpoints[new], position + 1, &proof).is_none()); }
                if !proof.inclusion.path.is_empty() {
                    let mut changed = proof.clone(); changed.inclusion.path[0].header[0] ^= 1;
                    assert!(verify_source(&context, checkpoints[new], position, &changed).is_none());
                }
                inclusions += 1;
            }
        }
        assert_eq!(extensions, 8515);
        assert_eq!(inclusions, 8385);
        assert!(archive.prove_source(129, 129).is_err());
        assert!(archive.prove_extension(129, 128).is_err());
        assert_eq!(range_cover(usize::MAX, usize::MAX), Some(vec![]));
        let wide = range_cover(1, usize::MAX).unwrap();
        assert!(wide.len() <= 2 * usize::BITS as usize);
        assert_eq!(wide.last().unwrap().end(), Some(usize::MAX));
    }
}
