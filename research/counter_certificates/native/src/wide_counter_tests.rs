use super::*;

pub(super) fn explicit_bits(counters: &[usize]) -> Vec<bool> {
    let mut bits = vec![true];
    for &value in counters { bits.extend(std::iter::repeat_n(false, value)); bits.push(true); }
    bits
}

// Explicit bit slices, independently packed leaf bytes and a recursive tree.
// This does not read production packed words, block shifts or postorder nodes.
pub(super) fn oracle(bits: &[bool], width: usize) -> (RankDigest, usize, usize, u128, u128) {
    let leaves = bits.len().div_ceil(width);
    let (node, leaf_hashes, branches, mut byte_count, mut compressions, bytes) = if leaves == 1 {
        let mut bytes = b"ats-wide/leaf/v1\0".to_vec(); bytes.extend((bits.len() as u16).to_be_bytes());
        for word_bits in bits.chunks(64) {
            let mut value = 0u64;
            for (bit, &one) in word_bits.iter().enumerate() { if one { value |= 1u64 << bit; } }
            bytes.extend(value.to_le_bytes());
        }
        (RankDigest { ones: bits.iter().filter(|&&one| one).count(), hash: [0; 32] }, 1, 0, 0, 0, bytes)
    } else {
        let cut = (leaves / 2) * width;
        let a = oracle(&bits[..cut], width);
        let b = oracle(&bits[cut..], width);
        let mut bytes = b"ats-wide/branch/v1\0".to_vec();
        for (length, child) in [(cut, a.0), (bits.len() - cut, b.0)] {
            bytes.extend((length as u64).to_be_bytes()); bytes.extend((child.ones as u64).to_be_bytes()); bytes.extend(child.hash);
        }
        (RankDigest { ones: a.0.ones + b.0.ones, hash: [0; 32] }, a.1 + b.1, a.2 + b.2 + 1, a.3 + b.3, a.4 + b.4, bytes)
    };
    byte_count += bytes.len() as u128;
    compressions += (bytes.len() as u128 + 9).div_ceil(64);
    (RankDigest { hash: Sha256::digest(&bytes).into(), ..node }, leaf_hashes, branches, byte_count, compressions)
}

pub(super) fn cases() -> Vec<Vec<usize>> {
    let mut fixtures = Vec::new();
    for length in 0..=4u32 {
        for mut encoding in 0..3usize.pow(length) {
            let mut counters = Vec::new();
            for _ in 0..length { counters.push(encoding % 3); encoding /= 3; }
            fixtures.push(counters);
        }
    }
    for length in [1, 2, 4, 7, 17, 65] {
        fixtures.push(vec![0; length]);
        fixtures.push((0..length).map(|i| (17 * i + 3) % 71).collect());
        fixtures.push((0..length).map(|i| if i + 1 == length { 513 } else { 0 }).collect());
    }
    fixtures.push(vec![63, 64, 65, 127, 128, 129, 255, 256, 257]);
    fixtures.push(vec![0, 0, 255, 0, 256, 0, 257]);
    fixtures.push(vec![1025]);
    assert_eq!(fixtures.len(), 142);
    fixtures
}

#[test]
fn wide_counter_roots_selects_and_costs_match_independent_bits_at_every_block_boundary() {
    let mut trees = 0;
    let mut selects = 0;
    let mut counters_checked = 0;
    for counters in cases() {
        let bits = explicit_bits(&counters);
        let positions: Vec<_> = bits.iter().enumerate().filter_map(|(i, &one)| one.then_some(i)).collect();
        for width in [1, 2, 7, 8, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256] {
            let (tree, work) = WideCounterTree::build(&counters, width).unwrap();
            let root = tree.root();
            let expected = oracle(&bits, width as usize);
            assert_eq!(root, WideCounterRoot { block_bits: width, bit_len: bits.len(), node: expected.0 });
            assert_eq!(root.counters(), Some(counters.len()));
            assert_eq!(root.total(), Some(counters.iter().sum()));
            assert_eq!(work.counters, counters.len());
            assert_eq!(work.marker_writes, counters.len() + 1);
            assert_eq!(work.packed_words, bits.len().div_ceil(64));
            assert_eq!((work.leaf_hashes, work.branch_hashes, work.hashed_bytes, work.sha256_compressions),
                (expected.1, expected.2, expected.3, expected.4));
            let blocks = bits.len().div_ceil(width as usize);
            assert_eq!(work.hashes(), 2 * blocks - 1);
            assert_eq!(work.sha256_compressions, (3 * blocks - 2) as u128);
            assert_eq!(tree.packed_words(), bits.len().div_ceil(64));
            assert_eq!(tree.retained_nodes(), blocks - 1);
            assert_eq!(tree.heap_bytes(), 8 * bits.len().div_ceil(64) + std::mem::size_of::<RankDigest>() * (blocks - 1));
            for (ordinal, &position) in positions.iter().enumerate() {
                let (actual, proof) = tree.open_select(ordinal).unwrap();
                assert_eq!(actual, position);
                assert_eq!(verify_wide_select(root, ordinal, &proof), Some(position));
                assert!(proof.siblings.len() <= if blocks == 1 { 0 } else { blocks.ilog2() as usize + 1 });
                selects += 1;
            }
            for (index, &value) in counters.iter().enumerate() {
                let (actual, proof) = tree.open_counter(index).unwrap();
                assert_eq!(actual, value);
                assert!(verify_wide_counter(root, index, value, &proof));
                assert!(!verify_wide_counter(root, index, value + 1, &proof));
                counters_checked += 1;
            }
            assert!(tree.open_counter(counters.len()).is_err());
            assert!(tree.open_select(positions.len()).is_err());
            trees += 1;
        }
    }
    assert_eq!(trees, 1988);
    assert_eq!(selects, 12222);
    assert_eq!(counters_checked, 10234);
}

#[test]
fn wide_proofs_bind_payload_padding_ranks_weights_lengths_and_shape() {
    let counters = [0, 64, 0, 256, 1, 0, 7, 128, 512, 0];
    for width in [7, 64, 65, 127, 256] {
        let (tree, _) = WideCounterTree::build(&counters, width).unwrap();
        let root = tree.root();
        for ordinal in 0..root.node.ones {
            let (_, proof) = tree.open_select(ordinal).unwrap();
            let mut bad = proof.clone(); bad.words[0] ^= 1;
            assert!(verify_wide_select(root, ordinal, &bad).is_none());
            let length = (root.bit_len - proof.block_index * width as usize).min(width as usize);
            if length < 256 {
                let mut bad = proof.clone(); bad.words[length / 64] |= 1 << (length % 64);
                assert!(verify_wide_select(root, ordinal, &bad).is_none());
            }
            let mut bad = proof.clone(); bad.block_index = usize::MAX;
            assert!(verify_wide_select(root, ordinal, &bad).is_none());
            let mut bad = proof.clone(); bad.siblings.push(root.node);
            assert!(verify_wide_select(root, ordinal, &bad).is_none());
            for at in 0..proof.siblings.len() {
                let mut bad = proof.clone(); bad.siblings[at].ones += 1;
                assert!(verify_wide_select(root, ordinal, &bad).is_none());
                let mut bad = proof.clone(); bad.siblings[at].hash[0] ^= 1;
                assert!(verify_wide_select(root, ordinal, &bad).is_none());
            }
            if !proof.siblings.is_empty() {
                let mut bad = proof.clone(); bad.siblings.pop();
                assert!(verify_wide_select(root, ordinal, &bad).is_none());
            }
            let mut bad = root; bad.bit_len += 1;
            assert!(verify_wide_select(bad, ordinal, &proof).is_none());
            let mut bad = root; bad.node.ones += 1;
            assert!(verify_wide_select(bad, ordinal, &proof).is_none());
            let mut bad = root; bad.node.hash[0] ^= 1;
            assert!(verify_wide_select(bad, ordinal, &proof).is_none());
        }
    }
}

#[test]
fn wide_selection_matches_explicit_word_positions_and_original_roots_remain_usable() {
    let mut words = vec![0, 1, u64::MAX, 1 << 63, 0xaaaaaaaaaaaaaaaa, 0x5555555555555555];
    let mut value = 0x123456789abcdef0u64;
    for _ in 0..256 { value ^= value << 13; value ^= value >> 7; value ^= value << 17; words.push(value); }
    for word in words {
        let positions: Vec<_> = (0..64).filter(|&at| word >> at & 1 != 0).collect();
        for (rank, &position) in positions.iter().enumerate() { assert_eq!(selected_word_bit(word, rank), Some(position)); }
        assert_eq!(selected_word_bit(word, positions.len()), None);
    }
    let mut saved = Vec::new();
    for prefix in 1..=17 {
        let values: Vec<_> = (0..prefix).map(|i| 31 * i % 271).collect();
        let (tree, _) = WideCounterTree::build(&values, 256).unwrap();
        for (index, value) in values.into_iter().enumerate() {
            saved.push((tree.root(), index, value, tree.open_counter(index).unwrap().1));
        }
    }
    for (root, index, value, proof) in saved { assert!(verify_wide_counter(root, index, value, &proof)); }
}

#[test]
fn wide_roots_and_native_size_limits_reject_without_wrapping_or_padding_aliases() {
    for width in [0, 257, u32::MAX] { assert!(matches!(WideCounterTree::build(&[1], width), Err(Error::InvalidBlockWidth))); }
    assert!(matches!(WideCounterTree::build(&[usize::MAX], 256), Err(Error::SizeOverflow)));
    assert!(matches!(WideCounterTree::build(&[usize::MAX - 1, 0], 256), Err(Error::SizeOverflow)));
    let (tree, _) = WideCounterTree::build(&[], 256).unwrap();
    let (_, proof) = tree.open_select(0).unwrap();
    assert_eq!(verify_wide_select(tree.root(), 0, &proof), Some(0));
    for width in [0, 257, u32::MAX] {
        let root = WideCounterRoot { block_bits: width, ..tree.root() };
        assert!(root.counters().is_none() && root.total().is_none());
        assert!(verify_wide_select(root, 0, &proof).is_none());
    }
    let mut root = tree.root(); root.node.ones = 0;
    assert!(verify_wide_select(root, 0, &proof).is_none());
    let mut root = tree.root(); root.bit_len = 0;
    assert!(verify_wide_select(root, 0, &proof).is_none());
    let mut root = tree.root(); root.bit_len = usize::MAX;
    assert!(verify_wide_select(root, 0, &proof).is_none());
    assert!(verify_wide_select(tree.root(), usize::MAX, &proof).is_none());
    let mut bad = proof.clone(); bad.words[3] = 1 << 63;
    assert!(verify_wide_select(tree.root(), 0, &bad).is_none());
    assert!(leaf(0, [0; 4]).is_none() && leaf(257, [0; 4]).is_none());
    let node = RankDigest { ones: 1, hash: [0; 32] };
    assert!(branch(usize::MAX, node, 1, node).is_none());
}
