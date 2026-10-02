use crate::{ArchiveError, Checkpoint, EagerArchive, Event, Hash, QueryWork, SourceProof,
    SummaryProof, verify_source, verify_summary};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatestRecordProof { pub position: usize, pub inclusion: SourceProof }

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LatestProof { pub summary: SummaryProof, pub latest: Option<LatestRecordProof> }

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PositionedEvent { pub position: usize, pub event: Event }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LatestWork {
    pub summary: QueryWork,
    pub final_dictionary_bits: usize,
    pub inclusion_path_steps: usize,
    pub inclusion_cover_roots: usize,
}

/// Outer None rejects the proof; Some(None) is authenticated absence. As with
/// history verification, the checkpoint requires complete semantic auditing.
pub fn verify_latest(context: &Hash, cp: Checkpoint, key: &Hash, proof: &LatestProof) -> Option<Option<PositionedEvent>> {
    let summary = verify_summary(context, cp, key, &proof.summary)?;
    match (summary.last, &proof.latest) {
        (None, None) if summary.count == 0 => Some(None),
        (Some(position), Some(witness)) if summary.count > 0 && witness.position == position => {
            let event = verify_source(context, cp, position, &witness.inclusion)?;
            if event.key != *key { return None; }
            Some(Some(PositionedEvent { position, event }))
        }
        _ => None,
    }
}

pub fn verify_suffix_absence(context: &Hash, cp: Checkpoint, key: &Hash, start: usize, proof: &LatestProof) -> bool {
    if start > cp.count { return false; }
    match verify_latest(context, cp, key, proof) {
        Some(None) => true,
        Some(Some(value)) => value.position < start,
        None => false,
    }
}

impl EagerArchive {
    pub fn prove_latest(&self, count: usize, key: &Hash) -> Result<(LatestProof, LatestWork), ArchiveError> {
        let (summary, query_work) = self.prove_summary(count, key)?;
        let (position, steps) = self.last_position(count, key);
        let latest = position.map(|position| self.prove_source(count, position)
            .map(|inclusion| LatestRecordProof { position, inclusion })).transpose()?;
        let mut work = LatestWork { summary: query_work, final_dictionary_bits: steps, ..Default::default() };
        if let Some(witness) = &latest {
            work.inclusion_path_steps = witness.inclusion.inclusion.path.len();
            work.inclusion_cover_roots = witness.inclusion.inclusion.roots.len();
        }
        Ok((LatestProof { summary, latest }, work))
    }

    pub fn prove_suffix_absence(&self, count: usize, key: &Hash, start: usize) -> Result<(LatestProof, LatestWork), ArchiveError> {
        if start > count { return Err(ArchiveError::InvalidInterval); }
        let (proof, work) = self.prove_latest(count, key)?;
        if proof.latest.as_ref().is_some_and(|witness| witness.position >= start) { return Err(ArchiveError::NotAbsent); }
        Ok((proof, work))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BucketSeed, HistoryProof, QueryProof, SummaryAnswer, verify_history};
    use sha2::{Digest, Sha256};

    fn event(position: usize, label: u8) -> Event {
        Event { key: [label; 32], record: Sha256::digest(position.to_be_bytes()).into() }
    }
    fn seed() -> BucketSeed { BucketSeed { coefficients: [1 << 127, 0, 0, 0], offset: 0 } }

    #[test]
    fn every_small_latest_and_suffix_query_matches_original_source_prefixes() {
        let context = [129; 32];
        let mut latest_cases = 0;
        let mut suffix_cases = 0;
        for mask in 0..32 {
            let events: Vec<_> = (0..5).map(|i| event(i, (mask >> i & 1) as u8)).collect();
            let mut archive = EagerArchive::new(context);
            let mut saved = Vec::new();
            for count in 0..=5 {
                if count > 0 { archive.append(events[count - 1], |_| seed()).unwrap(); }
                let cp = archive.checkpoint(count).unwrap();
                for label in 0..3 {
                    let key = [label; 32];
                    let expected = events[..count].iter().enumerate().rev().find(|(_, event)| event.key == key)
                        .map(|(position, &event)| PositionedEvent { position, event });
                    let occurrences = events[..count].iter().filter(|event| event.key == key).count();
                    let (proof, work) = archive.prove_latest(count, &key).unwrap();
                    assert_eq!(verify_latest(&context, cp, &key, &proof), Some(expected));
                    assert_eq!(verify_summary(&context, cp, &key, &proof.summary), Some(SummaryAnswer { count: occurrences, last: expected.map(|value| value.position) }));
                    assert_eq!(work.summary.output, 0);
                    assert!(work.summary.searched_position_entries <= count);
                    assert!(work.final_dictionary_bits <= 256);
                    latest_cases += 1;
                    for start in 0..=count {
                        let absent = events[start..count].iter().all(|event| event.key != key);
                        assert_eq!(verify_suffix_absence(&context, cp, &key, start, &proof), absent);
                        match archive.prove_suffix_absence(count, &key, start) {
                            Ok((generated, _)) => { assert!(absent); assert_eq!(generated, proof); }
                            Err(error) => { assert!(!absent); assert_eq!(error, ArchiveError::NotAbsent); }
                        }
                        suffix_cases += 1;
                    }
                    assert!(!verify_suffix_absence(&context, cp, &key, count + 1, &proof));
                    saved.push((cp, key, proof, expected));
                }
            }
            for (cp, key, proof, expected) in saved {
                assert_eq!(archive.prove_latest(cp.count, &key).unwrap().0, proof);
                assert_eq!(verify_latest(&context, cp, &key, &proof), Some(expected));
            }
        }
        assert_eq!(latest_cases, 576);
        assert_eq!(suffix_cases, 2016);
    }

    #[test]
    fn latest_claims_bind_singleton_keys_group_counts_and_the_actual_last_record() {
        let context = [140; 32];
        for count_for_key in [1, 2] {
            let mut archive = EagerArchive::new(context);
            for i in 0..8 { archive.append(event(i, u8::from(i >= count_for_key)), |_| seed()).unwrap(); }
            let key = [0; 32];
            let cp = archive.checkpoint(8).unwrap();
            let (original, _) = archive.prove_latest(8, &key).unwrap();
            let QueryProof::Claim { group, .. } = &original.summary.roots[0] else { panic!("collision-free present fixture"); };
            assert_eq!(group.count, count_for_key);
            assert!(verify_latest(&context, cp, &key, &original).is_some());
            // Key 2 collides with key 0 under these parameters. A singleton
            // certificate must recompute its key-dependent leaf hash.
            assert!(verify_summary(&context, cp, &[2; 32], &original.summary).is_none());
            assert!(verify_history(&context, cp, &key, &HistoryProof { roots: original.summary.roots.clone() }).is_none());
            let full = archive.prove_history(8, &key).unwrap().0;
            assert!(verify_summary(&context, cp, &key, &SummaryProof { roots: full.roots }).is_none());
            for mutation in 0..10 {
                let mut proof = original.clone();
                let QueryProof::Claim { group, certificate, singleton_record, .. } = &mut proof.summary.roots[0] else { unreachable!() };
                match mutation {
                    0 => { group.count += 1; }
                    1 => { group.last += 1; }
                    2 => { group.hash[0] ^= 1; }
                    3 => { certificate.path.pop(); }
                    4 => { *singleton_record = if count_for_key == 1 { None } else { Some([0; 32]) }; }
                    5 => { proof.latest = None; }
                    6 => { proof.latest.as_mut().unwrap().inclusion.event.key[0] ^= 1; }
                    7 => { proof.latest.as_mut().unwrap().inclusion.event.record[0] ^= 1; }
                    8 => { proof.latest.as_mut().unwrap().position += 1; }
                    9 => { proof.summary.roots.clear(); }
                    _ => unreachable!(),
                }
                assert!(verify_latest(&context, cp, &key, &proof).is_none());
            }
            if count_for_key == 2 {
                let mut stale = original.clone();
                stale.latest = Some(LatestRecordProof { position: 0, inclusion: archive.prove_source(8, 0).unwrap() });
                assert!(verify_source(&context, cp, 0, &stale.latest.as_ref().unwrap().inclusion).is_some());
                assert!(verify_latest(&context, cp, &key, &stale).is_none());
            }
            let absent_key = [3; 32];
            let (mut absent, _) = archive.prove_latest(8, &absent_key).unwrap();
            assert_eq!(verify_latest(&context, cp, &absent_key, &absent), Some(None));
            absent.latest = original.latest;
            assert!(verify_latest(&context, cp, &absent_key, &absent).is_none());
        }
    }

    #[test]
    fn repeated_key_latest_uses_one_group_summary_without_history_enumeration() {
        let context = [151; 32];
        let mut archive = EagerArchive::new(context);
        let mut saved = Vec::new();
        for i in 0..4096 {
            archive.append(event(i, 0), |_| seed()).unwrap();
            let count = i + 1;
            if count.is_power_of_two() {
                let cp = archive.checkpoint(count).unwrap();
                let (proof, work) = archive.prove_latest(count, &[0; 32]).unwrap();
                assert_eq!(work.summary.visited, 1);
                assert_eq!(work.summary.splits, 0);
                assert_eq!(work.summary.output, 0);
                assert_eq!(verify_latest(&context, cp, &[0; 32], &proof), Some(Some(PositionedEvent { position: i, event: event(i, 0) })));
                if count > 1 {
                    let QueryProof::Claim { group, .. } = &proof.summary.roots[0] else { unreachable!() };
                    assert_eq!(group.count, count);
                    assert_eq!(work.summary.groups, 1);
                    assert_eq!(work.inclusion_path_steps, count.trailing_zeros() as usize);
                }
                saved.push((cp, proof));
            }
        }
        for (cp, proof) in saved {
            assert_eq!(archive.prove_latest(cp.count, &[0; 32]).unwrap().0, proof);
        }
        assert!(archive.prove_latest(4097, &[0; 32]).is_err());
        assert_eq!(archive.prove_suffix_absence(4096, &[0; 32], 4097), Err(ArchiveError::InvalidInterval));
    }
}
