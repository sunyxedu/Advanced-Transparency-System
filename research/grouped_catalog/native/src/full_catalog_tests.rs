use super::*;
use crate::{CommittedValue, CompactCatalog, verify_catalog};

fn entry(index: usize) -> CatalogEntry {
    let mut key = [0; 32];
    key[..8].copy_from_slice(&((index * 2 + 2) as u64).to_be_bytes());
    CatalogEntry { key, value: CommittedValue { count: 1, digest: [index as u8; 32],
        first: index, first_digest: [index as u8; 32], last: index, last_digest: [index as u8; 32] } }
}

#[test]
fn implicit_full_catalog_matches_canonical_paths_at_every_pause() {
    let mut paths = 0;
    for size in 0..=257 {
        let entries: Vec<_> = (0..size).map(entry).collect();
        let expected = CompactCatalog::build(&entries, 1).unwrap();
        let mut builder = FullCatalogBuilder::new(entries.clone());
        let reserved = builder.heap_bytes();
        assert_eq!(builder.advance(0), 0);
        while !builder.complete() {
            assert_eq!(builder.advance(1), 1);
            assert_eq!(builder.heap_bytes(), reserved);
        }
        assert_eq!(builder.steps(), if size == 0 { 0 } else { 3 * size - 2 });
        assert_eq!(builder.hash_count(), if size == 0 { 0 } else { 2 * size - 1 });
        assert_eq!(builder.advance(17), 0);
        let catalog = builder.finish();
        assert_eq!(catalog.len(), size);
        assert_eq!(catalog.root(), expected.root());
        assert_eq!(catalog.hashes.len(), catalog.hashes.capacity());
        for number in 0..=(2 * size + 3) {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(number as u64).to_be_bytes());
            let proof = catalog.prove(&key);
            let reference = expected.prove(&key, |rank| entries.get(rank).copied()).unwrap();
            assert_eq!(proof, reference.proof);
            assert!(verify_catalog(&catalog.root(), &key, proof.answer(&key), &proof, expected.depth_bound()));
            paths += 1;
        }
    }
    assert_eq!(paths, 67_338);
}
