use super::*;

fn raw(position: usize) -> Vec<u8> {
    (0..position % 39).map(|offset| (position ^ offset) as u8).collect()
}

fn oracle(inputs: &[Vec<u8>]) -> DigestBytes {
    if inputs.is_empty() { return Sha256::digest([]).into(); }
    let mut bytes = Vec::new();
    if inputs.len() == 1 {
        bytes.push(0);
        bytes.extend_from_slice(&inputs[0]);
    } else {
        let split = 1usize << (inputs.len() - 1).ilog2();
        bytes.push(1);
        bytes.extend_from_slice(&oracle(&inputs[..split]));
        bytes.extend_from_slice(&oracle(&inputs[split..]));
    }
    Sha256::digest(bytes).into()
}

fn inclusion_oracle(inputs: &[Vec<u8>], position: usize) -> Vec<DigestBytes> {
    if inputs.len() == 1 { return Vec::new(); }
    let split = 1usize << (inputs.len() - 1).ilog2();
    let (mut result, sibling) = if position < split {
        (inclusion_oracle(&inputs[..split], position), oracle(&inputs[split..]))
    } else { (inclusion_oracle(&inputs[split..], position - split), oracle(&inputs[..split])) };
    result.push(sibling);
    result
}

fn consistency_oracle(inputs: &[Vec<u8>], old: usize, known: bool) -> Vec<DigestBytes> {
    if old == 0 { return Vec::new(); }
    if old == inputs.len() { return if known { Vec::new() } else { vec![oracle(inputs)] }; }
    let split = 1usize << (inputs.len() - 1).ilog2();
    let (mut result, sibling) = if old <= split {
        (consistency_oracle(&inputs[..split], old, known), oracle(&inputs[split..]))
    } else { (consistency_oracle(&inputs[split..], old - split, false), oracle(&inputs[..split])) };
    result.push(sibling);
    result
}

fn check_budget(count: usize, proof: &GeneratedSourceProof) {
    let height = if count <= 1 { 0 } else { (count - 1).ilog2() as usize + 1 };
    assert!(proof.work.recursive_steps <= height + 1);
    assert!(proof.hashes.len() <= height + 1);
    assert!(proof.work.node_reads <= 2 * height + 1);
    assert!(proof.work.fold_hashes <= height);
    assert!(proof.work.nonperfect_ranges <= 1);
    assert_eq!(proof.work.node_reads, proof.hashes.len() + proof.work.fold_hashes);
}

#[test]
fn source_archive_proofs_match_raw_recursive_oracle_for_every_small_prefix_pair() {
    let mut archive = SourceArchive::new();
    assert!(archive.is_empty());
    assert_eq!(archive.heap_bytes(), 0);
    let mut inputs = Vec::new();
    let mut checkpoints = vec![archive.checkpoint(0).unwrap()];
    for position in 0..129 {
        let input = raw(position);
        let (checkpoint, work) = archive.append(&input).unwrap();
        inputs.push(input);
        let count = position + 1;
        assert_eq!(archive.len(), count);
        assert_eq!(work.leaf_hash_bytes, inputs[position].len() + 1);
        assert_eq!(work.parent_hashes, position.trailing_ones() as usize);
        assert_eq!(work.root_fold_hashes, count.count_ones() as usize - 1);
        assert_eq!(work.retained_nodes, work.parent_hashes + 1);
        assert_eq!(archive.retained_nodes(), 2 * count - count.count_ones() as usize);
        assert_eq!(checkpoint.root, oracle(&inputs));
        assert_eq!(checkpoint, archive.checkpoint(count).unwrap());
        checkpoints.push(checkpoint);
        let rows = count.ilog2() as usize + 1;
        assert!(work.descriptor_bytes_bound <= rows * std::mem::size_of::<ObjectArena<DigestBytes>>());
        assert!(archive.heap_bytes() <= 4 * count * std::mem::size_of::<DigestBytes>()
            + rows * usize::BITS as usize * std::mem::size_of::<Vec<DigestBytes>>()
            + archive.nodes.capacity() * std::mem::size_of::<ObjectArena<DigestBytes>>());
        for old in 0..=count {
            let proof = archive.prove_consistency(old, count).unwrap();
            assert_eq!(proof.hashes, consistency_oracle(&inputs, old, true));
            check_budget(count, &proof);
            assert!(verify_source_consistency(&checkpoints[old], &checkpoint, &proof.hashes));
        }
        for index in 0..count {
            let proof = archive.prove_inclusion(count, index).unwrap();
            assert_eq!(proof.hashes, inclusion_oracle(&inputs, index));
            check_budget(count, &proof);
            assert!(verify_source_inclusion(&checkpoint, index, &source_leaf_digest(&inputs[index]), &proof.hashes));
        }
    }
    let before = archive.heap_bytes();
    for count in 0..checkpoints.len() {
        assert_eq!(archive.checkpoint(count).unwrap(), checkpoints[count]);
        for old in 0..=count {
            let proof = archive.prove_consistency(old, count).unwrap();
            assert!(verify_source_consistency(&checkpoints[old], &checkpoints[count], &proof.hashes));
        }
    }
    assert_eq!(archive.heap_bytes(), before);
}

#[test]
fn source_paths_reject_changed_digests_lengths_positions_and_noncanonical_proofs() {
    let mut archive = SourceArchive::new();
    for position in 0..37 { archive.append(&raw(position)).unwrap(); }
    let empty = archive.checkpoint(0).unwrap();
    let checkpoint = archive.checkpoint(37).unwrap();
    assert!(verify_source_consistency(&empty, &checkpoint, &[]));
    assert!(verify_source_consistency(&checkpoint, &checkpoint, &[]));
    let wrong_empty = SourceCheckpoint { count: 0, root: [9; 32] };
    assert!(!verify_source_consistency(&wrong_empty, &checkpoint, &[]));
    assert!(!verify_source_consistency(&empty, &wrong_empty, &[]));
    assert!(!verify_source_consistency(&checkpoint, &empty, &[]));
    assert_eq!(archive.checkpoint(38), Err(SourceError::UnknownCheckpoint));
    assert_eq!(archive.prove_consistency(3, 38), Err(SourceError::UnknownCheckpoint));
    assert_eq!(archive.prove_consistency(37, 3), Err(SourceError::InvalidRange));
    assert_eq!(archive.prove_inclusion(37, 37), Err(SourceError::InvalidPosition));
    assert_eq!(archive.prove_inclusion(38, 0), Err(SourceError::UnknownCheckpoint));
    assert_eq!(archive.prove_inclusion(0, 0), Err(SourceError::InvalidPosition));
    for old in 1..37 {
        let original = archive.checkpoint(old).unwrap();
        let proof = archive.prove_consistency(old, 37).unwrap().hashes;
        assert!(!proof.is_empty());
        let mut changed = original;
        changed.root[0] ^= 1;
        assert!(!verify_source_consistency(&changed, &checkpoint, &proof));
        let mut changed = checkpoint;
        changed.root[0] ^= 1;
        assert!(!verify_source_consistency(&original, &changed, &proof));
        for index in 0..proof.len() {
            let mut changed = proof.clone();
            changed[index][0] ^= 1;
            assert!(!verify_source_consistency(&original, &checkpoint, &changed));
            changed = proof.clone();
            changed.remove(index);
            assert!(!verify_source_consistency(&original, &checkpoint, &changed));
        }
        let mut changed = proof.clone();
        changed.push([1; 32]);
        assert!(!verify_source_consistency(&original, &checkpoint, &changed));
    }
    for position in 0..37 {
        let leaf = source_leaf_digest(&raw(position));
        let proof = archive.prove_inclusion(37, position).unwrap().hashes;
        let mut changed = leaf;
        changed[0] ^= 1;
        assert!(!verify_source_inclusion(&checkpoint, position, &changed, &proof));
        assert!(!verify_source_inclusion(&checkpoint, (position + 1) % 37, &leaf, &proof));
        for index in 0..proof.len() {
            let mut changed = proof.clone();
            changed[index][0] ^= 1;
            assert!(!verify_source_inclusion(&checkpoint, position, &leaf, &changed));
            changed = proof.clone();
            changed.remove(index);
            assert!(!verify_source_inclusion(&checkpoint, position, &leaf, &changed));
        }
        let mut changed = proof.clone();
        changed.push([1; 32]);
        assert!(!verify_source_inclusion(&checkpoint, position, &leaf, &changed));
    }
    let oversized = vec![[0; 32]; usize::BITS as usize + 2];
    assert!(!verify_source_consistency(&empty, &checkpoint, &oversized));
    assert!(!verify_source_inclusion(&checkpoint, 0, &[0; 32], &oversized));
}

#[test]
fn source_verifiers_handle_virtual_uniform_trees_near_native_size_limit() {
    // Repeated identical leaves define huge mathematical trees without ever
    // allocating them. This tests verifier arithmetic, not huge storage.
    let leaf = source_leaf_digest(b"repeated");
    let mut complete = vec![leaf];
    for height in 1..usize::BITS as usize {
        complete.push(source_branch(complete[height - 1], complete[height - 1]));
    }
    fn root(size: usize, complete: &[DigestBytes]) -> DigestBytes {
        if size == 0 { return empty_root(); }
        if size.is_power_of_two() { return complete[size.ilog2() as usize]; }
        let split = 1usize << (size - 1).ilog2();
        source_branch(complete[split.ilog2() as usize], root(size - split, complete))
    }
    fn inclusion(size: usize, position: usize, complete: &[DigestBytes]) -> Vec<DigestBytes> {
        if size == 1 { return Vec::new(); }
        let split = 1usize << (size - 1).ilog2();
        let (mut proof, sibling) = if position < split {
            (inclusion(split, position, complete), root(size - split, complete))
        } else { (inclusion(size - split, position - split, complete), root(split, complete)) };
        proof.push(sibling); proof
    }
    fn consistency(old: usize, new: usize, known: bool, complete: &[DigestBytes]) -> Vec<DigestBytes> {
        if old == new { return if known { Vec::new() } else { vec![root(new, complete)] }; }
        let split = 1usize << (new - 1).ilog2();
        let (mut proof, sibling) = if old <= split {
            (consistency(old, split, known, complete), root(new - split, complete))
        } else { (consistency(old - split, new - split, false, complete), root(split, complete)) };
        proof.push(sibling); proof
    }
    for height in 1..usize::BITS {
        let size = 1usize << height;
        for count in [size - 1, size, size + 1, usize::MAX - size / 2, usize::MAX] {
            let checkpoint = SourceCheckpoint { count, root: root(count, &complete) };
            for position in [0, count / 2, count - 1] {
                let proof = inclusion(count, position, &complete);
                assert!(verify_source_inclusion(&checkpoint, position, &leaf, &proof));
            }
            for old in [1, count / 2 + 1, count] {
                let original = SourceCheckpoint { count: old, root: root(old, &complete) };
                let proof = consistency(old, count, true, &complete);
                assert!(verify_source_consistency(&original, &checkpoint, &proof));
            }
        }
    }
}
