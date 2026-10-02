use super::*;
use std::collections::{BTreeMap, BTreeSet};

fn digest(parts: &[&[u8]]) -> Hash {
    let mut bytes = Vec::new(); for part in parts { bytes.extend_from_slice(part); }
    Sha256::digest(bytes).into()
}
// Literal-byte, source-only rebuild. No production hash helpers, insertion
// routine, persistent nodes, proof siblings or cached checkpoints supply roots.
fn source_root(context: Hash, events: &[Event]) -> Checkpoint {
    let mut groups: BTreeMap<Hash, Vec<(usize, Hash)>> = BTreeMap::new();
    for (i, event) in events.iter().enumerate() { groups.entry(event.key).or_default().push((i, event.record)); }
    let leaves: Vec<_> = groups.iter().map(|(key, rows)| {
        let mut head = digest(&[b"ats-baseline/chain-empty/v1\0", &context, key]);
        for (j, (i, record)) in rows.iter().enumerate() {
            head = digest(&[b"ats-baseline/chain-step/v1\0", &context, key, &head,
                &((j + 1) as u64).to_be_bytes(), &(*i as u64).to_be_bytes(), record]);
        }
        let (last, record) = rows.last().unwrap();
        (*key, digest(&[b"ats-baseline/map-leaf/v1\0", &context, key, &(rows.len() as u64).to_be_bytes(),
            &head, &(*last as u64).to_be_bytes(), record]))
    }).collect();
    fn trie(context: Hash, rows: &[(Hash, Hash)]) -> Hash {
        if rows.is_empty() { return digest(&[b"ats-baseline/map-empty/v1\0", &context]); }
        if rows.len() == 1 { return rows[0].1; }
        let first = rows[0].0; let last = rows.last().unwrap().0;
        let bit = (0..256).find(|&i| ((first[i / 8] ^ last[i / 8]) >> (7 - i % 8)) & 1 != 0).unwrap();
        let split = rows.iter().position(|(key, _)| (key[bit / 8] >> (7 - bit % 8)) & 1 != 0).unwrap();
        digest(&[b"ats-baseline/map-branch/v1\0", &context, &(bit as u16).to_be_bytes(),
            &trie(context, &rows[..split]), &trie(context, &rows[split..])])
    }
    Checkpoint { count: events.len(), root: digest(&[b"ats-baseline/map-checkpoint/v1\0", &context,
        &(events.len() as u64).to_be_bytes(), &trie(context, &leaves)]) }
}
fn key(label: usize) -> Hash { Sha256::digest((label as u64).to_be_bytes()).into() }
fn event(position: usize, key: Hash) -> Event { Event { key, record: digest(&[b"event", &(position as u64).to_be_bytes()]) } }
fn assert_cost(event: Event, proof: &MapProof, work: MapTransitionWork) {
    let h = proof.path.len();
    let bit = proof.terminal.and_then(|(key, _)| (0..256).find(|&i| ((key[i / 8] ^ event.key[i / 8]) >> (7 - i % 8)) & 1 != 0));
    let new_key = proof.terminal.is_none_or(|(key, _)| key != event.key);
    let cut = bit.map_or(h, |b| proof.path.iter().filter(|step| usize::from(step.bit) < b).count());
    assert_eq!(work.old_branches, h);
    assert_eq!(work.new_branches, cut + usize::from(bit.is_some()));
    assert_eq!(work.new_key, new_key);
    assert_eq!(work.hashes, if proof.terminal.is_none() { 6 } else if new_key { h + cut + 7 } else { 2 * h + 5 });
    assert_eq!(work.key_bytes_scanned, if proof.terminal.is_none() { 0 } else { bit.map_or(32, |b| b / 8 + 1) });
}

#[test]
fn witnessed_map_updates_exhaust_all_small_states_against_literal_source_roots() {
    let context = [117; 32]; let mut alphabet = [[0; 32]; 4];
    alphabet[1][31] = 1; alphabet[2][0] = 128; alphabet[3][31] = 255;
    let mut checks = 0;
    for length in 0..=5u32 {
        for encoded in 0..4usize.pow(length) {
            let mut archive = PersistentHistoryMap::new(context); let mut events = Vec::new(); let mut digits = encoded;
            for i in 0..length as usize {
                let row = event(i, alphabet[digits % 4]); digits /= 4;
                archive.append(row).unwrap(); events.push(row);
            }
            let old = source_root(context, &events); assert_eq!(old, archive.checkpoint(events.len()).unwrap());
            for key in alphabet {
                let row = event(events.len(), key); let (proof, generation) = archive.prove_map(events.len(), &key).unwrap();
                assert_eq!(generation.branch_reads, proof.path.len());
                assert_eq!(generation.source_event_reads, usize::from(!events.is_empty()));
                let (new, work) = verify_map_transition(&context, old, row, &proof).unwrap();
                events.push(row); assert_eq!(new, source_root(context, &events)); events.pop();
                assert_cost(row, &proof, work); checks += 1;
            }
        }
    }
    assert_eq!(checks, 5460);
}

#[test]
fn witnessed_updates_preserve_original_proofs_and_charge_all_structured_paths() {
    let mut checks = 0;
    for pattern in 0..3 {
        let context = [118 + pattern; 32]; let mut archive = PersistentHistoryMap::new(context);
        let mut events = Vec::new(); let mut saved = Vec::new();
        for i in 0..257 {
            let row = event(i, key(match pattern { 0 => i, 1 => 0, _ => i % 17 }));
            let old = source_root(context, &events); let proof = archive.prove_map(i, &row.key).unwrap().0;
            let (next, work) = verify_map_transition(&context, old, row, &proof).unwrap(); assert_cost(row, &proof, work);
            archive.append(row).unwrap(); events.push(row);
            assert_eq!(next, source_root(context, &events)); assert_eq!(next, archive.checkpoint(i + 1).unwrap());
            saved.push((old, row, proof, next)); checks += 1;
        }
        for (old, row, proof, next) in saved {
            assert_eq!(archive.prove_map(old.count, &row.key).unwrap().0, proof);
            assert_eq!(verify_map_transition(&context, old, row, &proof).unwrap().0, next);
        }
    }
    assert_eq!(checks, 771);
}

#[test]
fn witnessed_updates_cover_every_insertion_cut_and_the_full_radix_depth() {
    let context = [123; 32]; let mut archive = PersistentHistoryMap::new(context); let mut events = Vec::new();
    let mut keys = vec![[0; 32]];
    for b in (0..256usize).rev() { let mut key = [0; 32]; key[b / 8] = 1 << (7 - b % 8); keys.push(key); }
    let mut max_depth = 0; let mut cuts = BTreeSet::new(); let mut checks = 0;
    // Descending bits insert above the old subtree; then update every key,
    // including the depth-256 path. Existing nodes never supply expected roots.
    for key in keys.iter().chain(keys.iter()) {
        let row = event(events.len(), *key); let old = source_root(context, &events);
        let proof = archive.prove_map(events.len(), key).unwrap().0;
        let (next, work) = verify_map_transition(&context, old, row, &proof).unwrap(); assert_cost(row, &proof, work);
        max_depth = max_depth.max(proof.path.len());
        archive.append(row).unwrap(); events.push(row);
        assert_eq!(next, source_root(context, &events)); assert_eq!(next, archive.checkpoint(events.len()).unwrap()); checks += 1;
    }
    // A fixed tree split on even bits permits inserts at every odd-bit cut.
    let mut base = PersistentHistoryMap::new(context); let mut initial = vec![event(0, [0; 32])];
    base.append(initial[0]).unwrap();
    for b in (0..256usize).step_by(2) {
        let mut key = [0; 32]; key[b / 8] = 1 << (7 - b % 8); let row = event(initial.len(), key);
        base.append(row).unwrap(); initial.push(row);
    }
    let old = source_root(context, &initial);
    for b in (1..256usize).step_by(2) {
        let mut key = [0; 32]; key[b / 8] = 1 << (7 - b % 8); let row = event(initial.len(), key);
        let proof = base.prove_map(initial.len(), &key).unwrap().0;
        let (next, work) = verify_map_transition(&context, old, row, &proof).unwrap(); assert_cost(row, &proof, work);
        cuts.insert(work.new_branches - 1);
        initial.push(row); assert_eq!(next, source_root(context, &initial)); initial.pop(); checks += 1;
    }
    assert_eq!(max_depth, 256); assert_eq!(cuts, (1..=128).collect()); assert_eq!(checks, 642);
}

#[test]
fn witnessed_updates_reject_changed_old_proofs_and_bind_the_exact_new_event() {
    let context = [129; 32]; let mut archive = PersistentHistoryMap::new(context);
    for i in 0..37 { archive.append(event(i, key(i % 11))).unwrap(); }
    let old = archive.checkpoint(37).unwrap(); let mut proof_cases = 0;
    for label in [0, 1000] {
        let row = event(37, key(label)); let proof = archive.prove_map(37, &row.key).unwrap().0;
        let expected = verify_map_transition(&context, old, row, &proof).unwrap().0;
        let mut variants = Vec::new();
        for field in 0..6 {
            let mut bad = proof.clone(); let (terminal, value) = bad.terminal.as_mut().unwrap();
            match field { 0 => terminal[0] ^= 1, 1 => value.count += 1, 2 => value.count = 0,
                3 => value.head[0] ^= 1, 4 => value.last.position += 1, _ => value.last.record[0] ^= 1 }
            variants.push(bad);
        }
        let mut bad = proof.clone(); bad.terminal = None; variants.push(bad);
        let mut bad = proof.clone(); bad.path.pop(); variants.push(bad);
        let mut bad = proof.clone(); bad.path.reverse(); variants.push(bad);
        let mut bad = proof.clone(); bad.path[0].sibling[0] ^= 1; variants.push(bad);
        let mut bad = proof.clone(); bad.path[0].bit = 256; variants.push(bad);
        let mut bad = proof.clone(); bad.path.insert(0, bad.path[0]); variants.push(bad);
        let mut bad = proof.clone(); bad.path = vec![bad.path[0]; 257]; variants.push(bad);
        let mut bad = proof.clone(); bad.terminal.as_mut().unwrap().1.count = usize::MAX; variants.push(bad);
        let mut bad = proof.clone(); bad.terminal.as_mut().unwrap().1.last.position = usize::MAX; variants.push(bad);
        for bad in variants { assert!(verify_map_transition(&context, old, row, &bad).is_none()); proof_cases += 1; }
        let mut bad_old = old; bad_old.root[0] ^= 1;
        assert!(verify_map_transition(&context, bad_old, row, &proof).is_none());
        bad_old = old; bad_old.count += 1; assert!(verify_map_transition(&context, bad_old, row, &proof).is_none());
        bad_old.count = usize::MAX; assert!(verify_map_transition(&context, bad_old, row, &proof).is_none());
        assert!(verify_map_transition(&[130; 32], old, row, &proof).is_none());
        // A changed NEW record is a valid different request; its endpoint must
        // differ from the caller-pinned expected root, not fail proof parsing.
        let mut changed = row; changed.record[0] ^= 1;
        assert_ne!(verify_map_transition(&context, old, changed, &proof).unwrap().0, expected);
        changed = row; changed.key[0] ^= 1;
        assert!(verify_map_transition(&context, old, changed, &proof).is_none_or(|(cp, _)| cp != expected));
    }
    assert_eq!(proof_cases, 30);
    let empty = PersistentHistoryMap::new(context); let genesis = empty.checkpoint(0).unwrap();
    let row = event(0, key(7)); let mut malformed = empty.prove_map(0, &row.key).unwrap().0;
    malformed.path.push(MapStep { bit: 0, sibling: [0; 32] });
    assert!(verify_map_transition(&context, genesis, row, &malformed).is_none());
}
