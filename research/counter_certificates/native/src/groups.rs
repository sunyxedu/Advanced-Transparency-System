use sha2::{Digest, Sha256};

use crate::{Hash, integer};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Occurrence {
    pub position: usize,
    pub record: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Group {
    pub count: usize,
    pub first: usize,
    pub last: usize,
    pub hash: Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Interval {
    pub start: usize,
    pub height: u32,
}

impl Interval {
    pub fn end(self) -> Option<usize> {
        let size = 1usize.checked_shl(self.height)?;
        if self.start % size != 0 { return None; }
        self.start.checked_add(size)
    }

    pub fn contains(self, other: Self) -> bool {
        let (Some(end), Some(other_end)) = (self.end(), other.end()) else { return false; };
        self.start <= other.start && other_end <= end
    }

    pub fn children(self) -> Option<(Self, Self)> {
        self.end()?;
        let height = self.height.checked_sub(1)?;
        Some((Self { start: self.start, height }, Self { start: self.start + (1usize << height), height }))
    }
}

impl Group {
    pub fn birth(self) -> Option<Interval> {
        let span = self.last.checked_sub(self.first)?.checked_add(1)?;
        if self.count == 0 || self.count > span || (self.count == 1) != (self.first == self.last) { return None; }
        let height = usize::BITS - (self.first ^ self.last).leading_zeros();
        let size = 1usize.checked_shl(height)?;
        let interval = Interval { start: self.first & !(size - 1), height };
        interval.end()?;
        Some(interval)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GroupError { InvalidPositions, InvalidChildGroups, SizeOverflow }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GroupWork {
    pub leaf_hashes: usize,
    pub branch_hashes: usize,
    pub stack_peak: usize,
}

pub fn singleton_group(context: &Hash, key: &Hash, occurrence: Occurrence) -> Result<Group, GroupError> {
    occurrence.position.checked_add(1).ok_or(GroupError::SizeOverflow)?;
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/group-leaf/v1\0");
    hash.update(context);
    hash.update(key);
    integer(&mut hash, occurrence.position);
    hash.update(occurrence.record);
    Ok(Group { count: 1, first: occurrence.position, last: occurrence.position, hash: hash.finalize().into() })
}

pub fn join_groups(context: &Hash, key: &Hash, left: Group, right: Group) -> Result<Group, GroupError> {
    left.birth().ok_or(GroupError::InvalidChildGroups)?;
    right.birth().ok_or(GroupError::InvalidChildGroups)?;
    if left.last >= right.first { return Err(GroupError::InvalidChildGroups); }
    let count = left.count.checked_add(right.count).ok_or(GroupError::SizeOverflow)?;
    let mut result = Group { count, first: left.first, last: right.last, hash: [0; 32] };
    let birth = result.birth().ok_or(GroupError::SizeOverflow)?;
    let (a, b) = birth.children().ok_or(GroupError::InvalidChildGroups)?;
    if left.first < a.start || left.last >= b.start || right.first < b.start || right.last >= birth.end().unwrap() {
        return Err(GroupError::InvalidChildGroups);
    }
    let mut hash = Sha256::new();
    hash.update(b"ats-counter/group-branch/v1\0");
    hash.update(context);
    hash.update(key);
    for value in [count, result.first, result.last, birth.start, birth.height as usize] { integer(&mut hash, value); }
    hash.update(left.hash);
    hash.update(right.hash);
    result.hash = hash.finalize().into();
    Ok(result)
}

/// Rebuild the canonical induced binary tree in linear output work. It does
/// not authenticate a source record or prove that this group is complete;
/// those are obligations of the enclosing counter/group protocol.
pub fn summarize_group(context: &Hash, key: &Hash, occurrences: &[Occurrence]) -> Result<(Option<Group>, GroupWork), GroupError> {
    let mut groups = Vec::new();
    let mut gaps = Vec::new();
    let mut work = GroupWork::default();
    let mut previous: Option<usize> = None;
    for &occurrence in occurrences {
        if let Some(position) = previous {
            if position >= occurrence.position { return Err(GroupError::InvalidPositions); }
            let gap = usize::BITS - (position ^ occurrence.position).leading_zeros();
            while gaps.last().is_some_and(|&top| top <= gap) {
                reduce(context, key, &mut groups, &mut gaps, &mut work)?;
            }
            gaps.push(gap);
        }
        groups.push(singleton_group(context, key, occurrence)?);
        work.leaf_hashes += 1;
        work.stack_peak = work.stack_peak.max(groups.len());
        previous = Some(occurrence.position);
    }
    while !gaps.is_empty() { reduce(context, key, &mut groups, &mut gaps, &mut work)?; }
    Ok((groups.pop(), work))
}

fn reduce(context: &Hash, key: &Hash, groups: &mut Vec<Group>, gaps: &mut Vec<u32>, work: &mut GroupWork) -> Result<(), GroupError> {
    gaps.pop().ok_or(GroupError::InvalidChildGroups)?;
    let right = groups.pop().ok_or(GroupError::InvalidChildGroups)?;
    let left = groups.pop().ok_or(GroupError::InvalidChildGroups)?;
    groups.push(join_groups(context, key, left, right)?);
    work.branch_hashes += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn occurrence(position: usize) -> Occurrence {
        Occurrence { position, record: Sha256::digest(position.to_be_bytes()).into() }
    }

    fn recursive(context: &Hash, key: &Hash, values: &[Occurrence]) -> Group {
        if values.len() == 1 { return singleton_group(context, key, values[0]).unwrap(); }
        let first = values[0].position;
        let last = values.last().unwrap().position;
        let height = usize::BITS - (first ^ last).leading_zeros();
        let middle = ((first >> height) << height) + (1usize << (height - 1));
        let cut = values.partition_point(|value| value.position < middle);
        join_groups(context, key, recursive(context, key, &values[..cut]), recursive(context, key, &values[cut..])).unwrap()
    }

    fn compare(values: &[Occurrence]) {
        let (group, work) = summarize_group(&[17; 32], &[29; 32], values).unwrap();
        assert_eq!(group, (!values.is_empty()).then(|| recursive(&[17; 32], &[29; 32], values)));
        assert_eq!(work.leaf_hashes, values.len());
        assert_eq!(work.branch_hashes, values.len().saturating_sub(1));
        assert!(work.stack_peak <= values.len().min(usize::BITS as usize));
    }

    #[test]
    fn stack_groups_match_recursive_dyadic_partitions_with_linear_hash_work() {
        for mask in 0usize..1 << 12 {
            let values: Vec<_> = (0..12).filter(|&i| mask >> i & 1 == 1).map(occurrence).collect();
            compare(&values);
        }
        for shift in 0..60 {
            let offset = 1usize << shift;
            for pattern in [vec![0, 1, 2], vec![0, 2, 7, 15], vec![0, 16, 127], vec![15, 16, 31, 32, 63, 64]] {
                let values: Vec<_> = pattern.into_iter().map(|p| occurrence(p + offset)).collect();
                compare(&values);
            }
        }
        for length in [1, 2, 3, 17, 256, 1025] {
            compare(&(0..length).map(|p| occurrence(3 * p)).collect::<Vec<_>>());
        }
        compare(&[occurrence(usize::MAX - 7), occurrence(usize::MAX - 6)]);
    }

    #[test]
    fn group_commitments_bind_context_key_records_order_and_every_occurrence() {
        let context = [17; 32];
        let key = [29; 32];
        let values: Vec<_> = [1, 3, 6, 8, 20, 31].into_iter().map(occurrence).collect();
        let original = summarize_group(&context, &key, &values).unwrap().0;
        assert_ne!(summarize_group(&[18; 32], &key, &values).unwrap().0, original);
        assert_ne!(summarize_group(&context, &[30; 32], &values).unwrap().0, original);
        for i in 0..values.len() {
            let mut changed = values.clone();
            changed.remove(i);
            assert_ne!(summarize_group(&context, &key, &changed).unwrap().0, original);
            let mut changed = values.clone();
            changed[i].record[0] ^= 1;
            assert_ne!(summarize_group(&context, &key, &changed).unwrap().0, original);
            let mut repeated = values.clone();
            repeated.insert(i, values[i]);
            assert_eq!(summarize_group(&context, &key, &repeated), Err(GroupError::InvalidPositions));
        }
        let mut reversed = values.clone();
        reversed.reverse();
        assert_eq!(summarize_group(&context, &key, &reversed), Err(GroupError::InvalidPositions));
        let wrong_left = summarize_group(&context, &key, &values[..4]).unwrap().0.unwrap();
        let wrong_right = summarize_group(&context, &key, &values[4..]).unwrap().0.unwrap();
        // This particular split happens to be canonical; splitting before index
        // 3 instead makes the right child span the root's midpoint at 16.
        assert_eq!(join_groups(&context, &key, wrong_left, wrong_right).unwrap(), original.unwrap());
        let left = summarize_group(&context, &key, &values[..3]).unwrap().0.unwrap();
        let right = summarize_group(&context, &key, &values[3..]).unwrap().0.unwrap();
        assert_eq!(join_groups(&context, &key, left, right), Err(GroupError::InvalidChildGroups));
    }

    #[test]
    fn group_geometry_and_native_limits_fail_closed() {
        assert_eq!(Interval { start: 1, height: 1 }.end(), None);
        assert_eq!(Interval { start: 0, height: usize::BITS }.end(), None);
        assert_eq!(Interval { start: usize::MAX, height: 0 }.end(), None);
        let mut group = singleton_group(&[0; 32], &[0; 32], occurrence(0)).unwrap();
        assert_eq!(group.birth(), Some(Interval { start: 0, height: 0 }));
        group.count = 0;
        assert_eq!(group.birth(), None);
        group.count = 2;
        assert_eq!(group.birth(), None);
        assert_eq!(singleton_group(&[0; 32], &[0; 32], occurrence(usize::MAX)), Err(GroupError::SizeOverflow));
        assert_eq!(summarize_group(&[0; 32], &[0; 32], &[occurrence(0), occurrence(usize::MAX - 1)]), Err(GroupError::SizeOverflow));
        assert!(!Interval { start: 0, height: 2 }.contains(Interval { start: 4, height: 1 }));
        assert!(Interval { start: 0, height: 2 }.contains(Interval { start: 2, height: 1 }));
    }
}
