use super::*;

fn explicit_markers(counters: &[usize]) -> (Vec<bool>, Vec<usize>) {
    let mut bits = vec![true];
    let mut positions = vec![0];
    for &value in counters {
        bits.extend(std::iter::repeat_n(false, value));
        positions.push(bits.len());
        bits.push(true);
    }
    (bits, positions)
}

fn oracle_tree(bits: &[bool], width: usize) -> Summary {
    let blocks: Vec<_> = bits.chunks(width).map(|chunk| {
        let block = chunk.iter().enumerate().fold(0u64, |word, (i, &bit)| word | (u64::from(bit) << i));
        leaf_hash(chunk.len(), block)
    }).collect();
    fn join(nodes: &[Summary]) -> Summary {
        if nodes.len() == 1 { return nodes[0]; }
        let mid = nodes.len() / 2;
        parent(join(&nodes[..mid]), join(&nodes[mid..])).unwrap()
    }
    join(&blocks)
}

fn check(counters: &[usize], width: u32) -> usize {
    let tree = CounterTree::build(counters, width).unwrap();
    let root = tree.root();
    let (bits, markers) = explicit_markers(counters);
    assert_eq!(root.summary, oracle_tree(&bits, width as usize));
    assert_eq!(root.counters(), Some(counters.len()));
    assert_eq!(root.total(), Some(counters.iter().sum()));
    let words = bits.len().div_ceil(width as usize);
    assert_eq!(tree.packed_words(), words);
    assert_eq!(tree.retained_nodes(), 2 * words - 1);
    assert_eq!(tree.heap_bytes(), words * 8 + (2 * words - 1) * std::mem::size_of::<Summary>());
    assert_eq!(tree.work(), BuildWork { counters: counters.len(), initialized_words: words,
        marker_writes: counters.len() + 1, leaf_hashes: words, branch_hashes: words - 1 });
    for (ordinal, &position) in markers.iter().enumerate() {
        let (actual, proof) = tree.open_select(ordinal).unwrap();
        assert_eq!(actual, position);
        assert_eq!(verify_select(root, ordinal, &proof), Some(position));
    }
    for (counter, &expected) in counters.iter().enumerate() {
        let (actual, proof) = tree.open_counter(counter).unwrap();
        assert_eq!(actual, expected);
        assert!(verify_counter(root, counter, expected, &proof));
        assert!(!verify_counter(root, counter, expected + 1, &proof));
    }
    assert_eq!(tree.open_counter(counters.len()).unwrap_err(), Error::OutsideCounter);
    assert_eq!(tree.open_select(markers.len()).unwrap_err(), Error::OutsideSelect);
    markers.len() + counters.len()
}

#[test]
fn packed_counter_openings_match_explicit_bits_and_independent_tree_shapes() {
    let mut arrays = 0;
    let mut proofs = 0;
    for length in 0..=6u32 {
        for mut code in 0..3usize.pow(length) {
            let mut counters = vec![0; length as usize];
            for counter in &mut counters { *counter = code % 3; code /= 3; }
            arrays += 1;
            for width in [1, 2, 3, 7, 16, 63, 64] { proofs += check(&counters, width); }
        }
    }
    assert_eq!(arrays, 1093);
    assert_eq!(proofs, 91_861);
    for counters in [vec![4096, 0, 1, 257, 1024], vec![0; 259], vec![1; 257],
        (0..257).map(|i| (i * 23) % 71).collect()] {
        for width in [1, 7, 31, 63, 64] { check(&counters, width); }
    }
}

#[test]
fn counter_proofs_reject_changed_counts_bits_rank_paths_and_roots() {
    let counters = [0, 1, 13, 0, 7, 64, 2, 8];
    let tree = CounterTree::build(&counters, 7).unwrap();
    let root = tree.root();
    let different = CounterTree::build(&[0, 1, 14, 0, 7, 64, 2, 8], 7).unwrap().root();
    for (index, &count) in counters.iter().enumerate() {
        let (_, proof) = tree.open_counter(index).unwrap();
        assert!(!verify_counter(root, index, usize::MAX, &proof));
        assert!(!verify_counter(different, index, count, &proof));
        for end in [false, true] {
            for mutation in 0..6 {
                let mut broken = proof.clone();
                let part = if end { &mut broken.end } else { &mut broken.start };
                match mutation {
                    0 => part.block ^= 1,
                    1 => part.block |= 1 << 63,
                    2 => part.leaf_index = usize::MAX,
                    3 => { part.siblings.pop(); },
                    4 => part.siblings[0].hash[0] ^= 1,
                    5 => part.siblings[0].ones ^= 1,
                    _ => unreachable!(),
                }
                assert!(!verify_counter(root, index, count, &broken), "index {index}, end {end}, mutation {mutation}");
            }
        }
        for other in 0..counters.len() {
            // Packed blocks can legitimately open several neighboring counters.
            // Reusing them must never authenticate a false value at another index.
            if counters[other] != count { assert!(!verify_counter(root, other, count, &proof)); }
        }
    }
    let saved = tree.open_counter(5).unwrap();
    for width in [3, 8, 32, 64] {
        let another = CounterTree::build(&[1, 200, 5], width).unwrap();
        assert!(!verify_counter(another.root(), 1, saved.0, &saved.1));
    }
    assert_eq!(tree.open_counter(5).unwrap(), saved);
}

#[test]
fn malformed_counter_roots_and_native_limits_are_rejected_without_overflow() {
    assert_eq!(CounterTree::build(&[1], 0).unwrap_err(), Error::InvalidBlockWidth);
    assert_eq!(CounterTree::build(&[1], 65).unwrap_err(), Error::InvalidBlockWidth);
    for values in [[usize::MAX, 0], [usize::MAX - 1, 1], [usize::MAX / 2, usize::MAX / 2]] {
        assert_eq!(CounterTree::build(&values, 64).unwrap_err(), Error::SizeOverflow);
    }
    let tree = CounterTree::build(&[0, 2], 3).unwrap();
    let (_, proof) = tree.open_counter(1).unwrap();
    let root = tree.root();
    for invalid in [CounterRoot { block_bits: 0, ..root }, CounterRoot { block_bits: 65, ..root },
        CounterRoot { summary: Summary { bit_len: 0, ..root.summary }, ..root },
        CounterRoot { summary: Summary { ones: 0, ..root.summary }, ..root },
        CounterRoot { summary: Summary { ones: usize::MAX, ..root.summary }, ..root }] {
        assert!(!verify_counter(invalid, 1, 2, &proof));
    }
    let huge = CounterRoot { block_bits: 1, summary: Summary { bit_len: usize::MAX, ones: 1, hash: [0; 32] } };
    let false_path = SelectProof { leaf_index: usize::MAX - 2, block: 1, siblings: vec![] };
    assert_eq!(verify_select(huge, 0, &false_path), None);
    let mut too_long = proof.start;
    too_long.siblings = vec![root.summary; 65];
    assert_eq!(verify_select(root, 0, &too_long), None);
}
