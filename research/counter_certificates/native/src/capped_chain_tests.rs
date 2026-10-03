use super::*;
use super::oracle::{Fixture, event, key};
use crate::*;

fn exclusion_units(p: &SetChainExclusion) -> usize {
    fn slot(p: &PackedSetOpening) -> usize { 1 + p.endpoints.iter().map(|e| 1 + e.siblings.len()).sum::<usize>() }
    match p {
        SetChainExclusion::Leaf(_) => 1,
        SetChainExclusion::Branch { query, owner, .. } => 2 + slot(query) + owner.as_ref().map_or(0,
            |o| 1 + 2 * o.source.path.len() + slot(&o.slot)),
    }
}
fn gap_units(gap: &CappedGapProof) -> usize {
    2 + gap.anchor.as_ref().map_or(0, |a| 2 + a.path.iter().map(|step| {
        let branch = if matches!(step.branch, CappedBranch::Plain) { 1 } else { 2 };
        branch + match &step.sibling { CappedGapSibling::Earlier(_) => 0,
            CappedGapSibling::Later(p) => exclusion_units(p) }
    }).sum::<usize>()) + gap.later.iter().map(|p| 1 + exclusion_units(p)).sum::<usize>()
}
fn check_query(f: &Fixture, count: usize, q: &Hash, thresholds: bool) -> (CappedQueryProof, usize) {
    let cp = f.cp(count); let proof = f.query(count, q); let values = f.values(count, q);
    let expected = values.last().map(|v| f.leaves[v.position]);
    assert_eq!(verify_capped_latest(f.context, cp, q, &proof), Some(expected));
    assert!(verify_capped_history(f.context, cp, q, &proof, &values));
    let mut checked = 0;
    if thresholds { for start in 0..=count + 1 {
        assert_eq!(verify_capped_suffix_absence(f.context, cp, q, start, &proof),
            start <= count && values.iter().all(|v| v.position < start)); checked += 1;
    } }
    let gap = expected.map_or(count, |v| count - v.position - 1);
    let height = (gap + 2).min(f.distinct[count] + 2).next_power_of_two().ilog2() as usize;
    let units = 1 + match &proof.claim {
        CappedClaim::Recent(p) => gap_units(p),
        CappedClaim::Snapshot { range, head } => {
            let (answer, work) = verify_head_snapshot_with_work(f.context.chain(), proof.endpoint.snapshot, q, head);
            assert_eq!(answer, Some(expected)); gap_units(range) + work.hashes.hashes()
        }
    };
    assert!(units <= 256 * height * height);
    (proof, checked)
}

#[test]
fn exhaustive_typed_snapshot_queries_and_original_source_extension_survive_future_publication() {
    let (mut streams, mut queries, mut thresholds, mut sources, mut extensions, mut retained) = (0, 0, 0, 0, 0, 0);
    for length in 0usize..=6 { for bits in 0..1usize << length {
        streams += 1;
        let mut f = Fixture::new((0..length).map(|i| event(i, (bits >> i) & 1)).collect());
        let mut saved = Vec::new(); let mut saved_sources = Vec::new(); let mut saved_extensions = Vec::new();
        for count in 0..=length {
            f.publish_to(count); let cp = f.cp(count);
            for label in [0, 1, 2, 999] {
                let q = key(label); let (p, t) = check_query(&f, count, &q, true);
                queries += 1; thresholds += t; saved.push((cp, q, p, f.values(count, &q)));
            }
            for position in 0..count {
                let p = f.source(count, position);
                assert_eq!(verify_capped_source(f.context, cp, position, &p), Some(f.leaves[position])); sources += 1;
                if count == length { saved_sources.push((cp, position, p)); }
            }
            for old in 0..=count {
                let p = f.extension(old, count);
                assert!(verify_capped_extension(f.context, f.cp(old), cp, &p)); extensions += 1;
                if count == length { saved_extensions.push((f.cp(old), cp, p)); }
            }
        }
        f.publish_to(f.leaves.len());
        for (cp, q, p, values) in saved {
            assert_eq!(f.query(cp.count, &q), p);
            assert!(verify_capped_history(f.context, cp, &q, &p, &values)); retained += 1;
        }
        for (cp, position, p) in saved_sources {
            assert_eq!(f.source(cp.count, position), p);
            assert_eq!(verify_capped_source(f.context, cp, position, &p), Some(f.leaves[position])); retained += 1;
        }
        for (old, new, p) in saved_extensions {
            assert_eq!(f.extension(old.count, new.count), p);
            assert!(verify_capped_extension(f.context, old, new, &p)); retained += 1;
        }
    } }
    assert_eq!((streams, queries, sources, extensions, retained), (127, 3076, 2046, 2815, 4487));
    eprintln!("capped small: streams={streams} latest/history={queries} suffix={thresholds} source={sources} extensions={extensions} retained={retained}");
}

#[test]
fn capped_larger_shapes_and_exact_typed_extension_hash_ledgers() {
    let (mut queries, mut sources, mut extensions, mut plain, mut full) = (0, 0, 0, 0, 0);
    let counts = [0, 1, 2, 3, 7, 8, 12, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 257];
    for pattern in 0..8 {
        let mut f = Fixture::new((0..257).map(|i| event(i, match pattern {
            0 => 0, 1 => i, 2 => i % 3, 3 => i % 37,
            4 => if i < 193 { 0 } else { i },
            5 => if i % 2 == 0 { 0 } else { i / 2 + 1 },
            6 => if i % 19 == 0 { i } else { 0 },
            _ => if i == 1 || i == 7 { 1 } else if i == 2 { 2 } else { 0 },
        })).collect());
        let mut saved = Vec::new();
        for &count in &counts {
            f.publish_to(count); let cp = f.cp(count);
            for label in [0, 1, 2, 18, 36, 128, 999] {
                let q = key(label); let (p, _) = check_query(&f, count, &q, false);
                saved.push((cp, q, p, f.values(count, &q))); queries += 1;
            }
            if count > 0 { for position in [0, count / 2, count - 1] {
                let p = f.source(count, position);
                assert_eq!(verify_capped_source(f.context, cp, position, &p), Some(f.leaves[position])); sources += 1;
                let h = (count - position + 1).next_power_of_two().ilog2() as usize;
                assert!(p.source.source.path.len() + p.source.later_roots.len() <= 4 * h);
            } }
            for &old in counts.iter().take_while(|&&old| old <= count) {
                let p = f.extension(old, count); assert!(verify_capped_extension(f.context, f.cp(old), cp, &p));
                let work = verify_capped_original_extension_with_work(f.context, p.old.chronology, p.new.chronology, &p.chronology).unwrap();
                let full_count = p.chronology.merge_branches.iter().filter(|b| matches!(b, CappedBranch::FullSet(_))).count();
                let plain_count = p.chronology.merge_branches.len() - full_count;
                assert_eq!((work.full_merges, work.plain_merges), (full_count, plain_count));
                assert_eq!(work.merges(), work.old_roots + work.suffix_roots - work.new_roots);
                assert_eq!(work.hashes(), work.old_roots + work.new_roots + 2 * full_count + plain_count + 4);
                let counts = [(2, b"ats-counter/peak-empty/v1\0".len() + 32),
                    (2, b"ats-counter/checkpoint/v2\0".len() + 72),
                    (work.old_roots + work.new_roots, b"ats-counter/peak-fold/v1\0".len() + 112),
                    (full_count, b"ats-packed-set/root/v1\0".len() + 104),
                    (full_count, b"ats-set-chain/branch/v1\0".len() + 144),
                    (plain_count, b"ats-capped-chain/plain/v1\0".len() + 112)];
                assert_eq!(work.hashed_bytes(), counts.iter().map(|&(n, bytes)| (n * bytes) as u128).sum::<u128>());
                assert_eq!(work.sha256_compressions(), counts.iter().map(|&(n, bytes)| (n * (bytes + 9).div_ceil(64)) as u128).sum::<u128>());
                assert!(work.peak_stack_entries <= work.stack_capacity);
                assert!(work.stack_capacity <= 6 * (usize::BITS - (count + 1).leading_zeros()) as usize);
                assert_eq!(work.heap_bytes(), work.stack_capacity * std::mem::size_of::<(Interval, Hash)>());
                plain += plain_count; full += full_count; extensions += 1;
            }
        }
        f.publish_to(f.leaves.len());
        for (cp, q, p, values) in saved {
            assert_eq!(f.query(cp.count, &q), p);
            assert!(verify_capped_history(f.context, cp, &q, &p, &values));
        }
    }
    assert_eq!((queries, sources, extensions), (1008, 408, 1368)); assert!(plain > 0 && full > 0);
    eprintln!("capped large: latest/history/retained={queries} source={sources} extensions={extensions} plain_merges={plain} full_merges={full}");
}

#[test]
fn plain_boundary_recent_paths_reject_retyping_stale_routes_and_endpoint_mutations() {
    let labels = [0, 1, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let mut f = Fixture::new(labels.iter().enumerate().map(|(i, &v)| event(i, v)).collect()); f.publish_to(12);
    let cp = f.cp(12); let q = key(1); let proof = f.query(12, &q); let mut rejected = 0;
    let CappedClaim::Recent(gap) = &proof.claim else { panic!("expected recent Plain path"); };
    assert_eq!(gap.anchor.as_ref().unwrap().leaf.position, 7);
    assert!(gap.anchor.as_ref().unwrap().path.iter().any(|step| step.branch == CappedBranch::Plain));
    assert_eq!(verify_capped_latest(f.context, cp, &q, &proof), Some(Some(f.leaves[7])));
    let stale = CappedQueryProof { endpoint: proof.endpoint, claim: CappedClaim::Snapshot {
        range: f.gap(12, &q, Some(6)), head: f.snapshots[&7].query(&q).unwrap().0 } };
    assert!(verify_capped_latest(f.context, cp, &q, &stale).is_none()); rejected += 1;
    let boundary_key = key(2); let boundary = f.query(12, &boundary_key);
    let CappedClaim::Snapshot { range, .. } = &boundary.claim else { panic!("expected snapshot route"); };
    assert_eq!(range.anchor.as_ref().unwrap().leaf.position, 6);
    assert_ne!(range.anchor.as_ref().unwrap().leaf.event.key, boundary_key);
    assert!(verify_capped_range_absence(f.context, boundary.endpoint.chronology, &boundary_key, 7, range));
    assert!(verify_capped_gap_latest(f.context, boundary.endpoint.chronology, &boundary_key, range).is_none()); rejected += 1;
    for start in [0, 6, 8, 13] {
        assert!(!verify_capped_range_absence(f.context, boundary.endpoint.chronology, &boundary_key, start, range)); rejected += 1;
    }
    for field in 0..8 {
        let mut changed = proof.clone(); let e = &mut changed.endpoint;
        match field {
            0 => e.chronology.count += 1, 1 => e.chronology.root[0] ^= 1, 2 => e.distinct += 1,
            3 => e.stage_start += 1, 4 => e.stage_distinct += 1,
            5 => e.snapshot.cut += 1, 6 => e.snapshot.distinct += 1, _ => e.snapshot.hash[0] ^= 1,
        }
        assert!(verify_capped_latest(f.context, cp, &q, &changed).is_none()); rejected += 1;
    }
    let other = CappedChainContext::new([144; 32]);
    assert!(verify_capped_latest(other, cp, &q, &proof).is_none()); rejected += 1;
    assert!(verify_capped_latest(f.context, Checkpoint { count: 13, ..cp }, &q, &proof).is_none()); rejected += 1;
    assert!(verify_capped_latest(f.context, cp, &key(2), &proof).is_none()); rejected += 1;
    let full_root = f.tree.find(Interval { start: 4, height: 1 }).set.as_ref().unwrap().root();
    for operation in 0..7 {
        let mut changed = proof.clone(); let CappedClaim::Recent(g) = &mut changed.claim else { unreachable!() };
        let a = g.anchor.as_mut().unwrap();
        match operation {
            0 => { a.path.pop(); },
            1 => a.path.push(a.path[0].clone()),
            2 => a.path[0].branch = CappedBranch::Plain,
            3 => a.path.last_mut().unwrap().branch = CappedBranch::FullSet(full_root),
            4 => a.leaf.chain[0] ^= 1,
            5 => g.prefix[0] ^= 1,
            _ => { g.later.pop(); },
        }
        assert!(verify_capped_latest(f.context, cp, &q, &changed).is_none()); rejected += 1;
    }
    // A genuine FullSet proof cannot be reinterpreted as exclusion under the
    // differently typed Plain root, even with the same source children.
    let interval = Interval { start: 4, height: 2 }; let node = f.tree.find(interval);
    assert_eq!(node.kind(), CappedBranch::Plain);
    let complete = crate::set_chain_oracle::Node::build(f.context.binding(), &f.leaves, interval);
    let exclusion = complete.exclusion(&key(999));
    assert!(verify_set_chain_exclusion(f.context.chain(), interval, complete.root, &key(999), &exclusion));
    assert!(!verify_set_chain_exclusion(f.context.chain(), interval, node.root, &key(999), &exclusion)); rejected += 1;
    let source = f.source(12, 6);
    for operation in 0..4 {
        let mut changed = source.clone();
        match operation {
            0 => { changed.source.source.path.pop(); },
            1 => changed.source.source.path.last_mut().unwrap().branch = CappedBranch::FullSet(full_root),
            2 => changed.source.source.leaf.event.record[0] ^= 1,
            _ => changed.source.later_roots.push([0; 32]),
        }
        assert!(verify_capped_source(f.context, cp, 6, &changed).is_none()); rejected += 1;
    }
    let ext = f.extension(7, 12);
    assert!(ext.chronology.merge_branches.iter().any(|b| *b == CappedBranch::Plain));
    for operation in 0..6 {
        let mut changed = ext.clone();
        match operation {
            0 => { changed.chronology.merge_branches.pop(); },
            1 => changed.chronology.merge_branches.push(CappedBranch::Plain),
            2 => *changed.chronology.merge_branches.iter_mut().find(|b| **b == CappedBranch::Plain).unwrap() = CappedBranch::FullSet(full_root),
            3 => changed.chronology.old_roots[0][0] ^= 1,
            4 => changed.chronology.suffix_roots[0][0] ^= 1,
            _ => changed.new.snapshot.hash[0] ^= 1,
        }
        assert!(!verify_capped_extension(f.context, f.cp(7), cp, &changed)); rejected += 1;
    }
    assert!(!verify_capped_extension(f.context, cp, f.cp(7), &ext)); rejected += 1;
    eprintln!("capped typed tampering: rejected={rejected}");
}

#[test]
fn false_snapshot_semantics_need_source_replay_and_native_shape_checks_do_not_overflow() {
    let labels = [0, 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut f = Fixture::new(labels.iter().enumerate().map(|(i, &v)| event(i, v)).collect()); f.publish_to(12);
    let q = key(1); let real = f.cp(12); let mut proof = f.query(12, &q);
    let mut heads = std::collections::BTreeMap::new();
    for &v in &f.leaves[..7] { heads.insert(v.event.key, v); }
    assert_eq!(heads[&q].position, 3); heads.insert(q, f.leaves[1]);
    let mut b = HeadSnapshotBuilder::new(f.context.chain(), 7, 3, HeadSnapshotMode::Table).unwrap();
    for &v in heads.values() { b.push(v).unwrap(); }
    let (HeadSnapshotProduct::Table(table), _) = b.finish().unwrap() else { unreachable!() };
    proof.endpoint.snapshot = table.root();
    let CappedClaim::Snapshot { head, .. } = &mut proof.claim else { unreachable!() };
    *head = table.query(&q).unwrap().0;
    let false_cp = proof.endpoint.checkpoint(f.context).unwrap(); assert_ne!(false_cp, real);
    assert!(verify_capped_latest(f.context, real, &q, &proof).is_none());
    assert_eq!(verify_capped_latest(f.context, false_cp, &q, &proof), Some(Some(f.leaves[1])));
    assert!(verify_capped_history(f.context, false_cp, &q, &proof, &[Occurrence { position: 1, record: f.leaves[1].event.record }]));
    let mut extension = f.extension(0, 12); extension.new = proof.endpoint;
    assert!(verify_capped_extension(f.context, f.cp(0), false_cp, &extension));
    assert_eq!(f.values(12, &q).len(), 2); // Full source reconstruction rejects the false descriptor.

    let ctx = f.context; let leaf = Interval { start: 0, height: 0 };
    for i in [leaf, Interval { start: 1, height: 1 }, Interval { start: 0, height: usize::BITS },
              Interval { start: usize::MAX - 1, height: 1 }] {
        assert!(capped_chain_branch(ctx, i, CappedBranch::Plain, [[0; 32]; 2]).is_none());
    }
    // Formal endpoint algebra only: a stage may finish beyond the address
    // space; testing t-b<a avoids overflowing a needless future boundary sum.
    let edge = CappedEndpoint { chronology: Checkpoint { count: usize::MAX, root: [7; 32] },
        snapshot: HeadSnapshotRoot { cut: usize::MAX - 1, distinct: 1, hash: [8; 32] },
        distinct: 1, stage_start: usize::MAX, stage_distinct: 1 };
    assert_eq!(edge.checkpoint(ctx), Some(oracle::endpoint_hash(ctx.binding(), edge)));
    let mut invalid = edge; invalid.snapshot.distinct = usize::MAX - 1;
    assert!(invalid.checkpoint(ctx).is_none());
    let mut invalid = edge; invalid.stage_start = usize::MAX - 1; assert!(invalid.checkpoint(ctx).is_none());
    let mut invalid = edge; invalid.stage_distinct = 0; assert!(invalid.checkpoint(ctx).is_none());
    let mut invalid = edge; invalid.distinct = 0; assert!(invalid.checkpoint(ctx).is_none());
    let mut invalid = f.endpoint(0); invalid.snapshot.distinct = 1; assert!(invalid.checkpoint(ctx).is_none());
    eprintln!("capped semantic boundary: false_snapshot=1 accepted_under_own_unaudited_root=1 canonical_root_rejects=1 native_extreme=1 malformed_shapes=9");
}
