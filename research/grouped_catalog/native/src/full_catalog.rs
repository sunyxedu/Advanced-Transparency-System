use crate::{CatalogEntry, CatalogProof, CatalogStep, DigestBytes,
    catalog_branch_hash, catalog_leaf_hash, empty_catalog_hash};

/// Internal full-directory control. Topology and separators are implicit in
/// the sorted entries; no routing helpers or copied child pointers are stored.
#[derive(Debug)]
pub(crate) struct FullCatalog {
    entries: Vec<CatalogEntry>,
    hashes: Vec<DigestBytes>,
}

impl FullCatalog {
    pub(crate) fn root(&self) -> DigestBytes {
        self.hashes.last().copied().unwrap_or_else(empty_catalog_hash)
    }

    pub(crate) fn len(&self) -> usize { self.entries.len() }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<CatalogEntry>()
            + self.hashes.capacity() * std::mem::size_of::<DigestBytes>()
    }

    pub(crate) fn prove(&self, key: &[u8; 32]) -> CatalogProof {
        let mut proof = CatalogProof { terminal: None, path: Vec::new() };
        if self.entries.is_empty() { return proof; }
        let (mut lo, mut hi, mut root) = (0, self.entries.len(), self.hashes.len() - 1);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let left = root - 2 * (hi - mid);
            let right = root - 1;
            let separator = self.entries[mid].key;
            let sibling = if *key < separator {
                root = left;
                hi = mid;
                self.hashes[right]
            } else {
                root = right;
                lo = mid;
                self.hashes[left]
            };
            proof.path.push(CatalogStep { separator, sibling });
        }
        proof.terminal = Some(self.entries[lo]);
        proof
    }
}

#[derive(Clone, Copy)]
struct Frame { lo: usize, hi: usize, finish: bool }

/// The caller supplies valid, strictly sorted canonical entries. One step
/// either expands a frame or hashes one node; no whole tree is built eagerly.
pub(crate) struct FullCatalogBuilder {
    catalog: FullCatalog,
    stack: Vec<Frame>,
    steps: usize,
    hashes: usize,
}

impl FullCatalogBuilder {
    pub(crate) fn new(entries: Vec<CatalogEntry>) -> Self {
        let count = entries.len();
        let hash_count = if count == 0 { 0 } else {
            count.checked_mul(2).and_then(|n| n.checked_sub(1)).expect("addressable catalog")
        };
        let depth = if count <= 1 { 0 } else { usize::BITS - (count - 1).leading_zeros() };
        let mut stack = Vec::with_capacity(2 * depth as usize + usize::from(count != 0));
        if count != 0 { stack.push(Frame { lo: 0, hi: count, finish: false }); }
        Self { catalog: FullCatalog { entries, hashes: Vec::with_capacity(hash_count) },
            stack, steps: 0, hashes: 0 }
    }

    pub(crate) fn complete(&self) -> bool { self.stack.is_empty() }
    pub(crate) fn steps(&self) -> usize { self.steps }
    pub(crate) fn hash_count(&self) -> usize { self.hashes }

    pub(crate) fn heap_bytes(&self) -> usize {
        self.catalog.heap_bytes() + self.stack.capacity() * std::mem::size_of::<Frame>()
    }

    pub(crate) fn advance(&mut self, budget: usize) -> usize {
        let mut used = 0;
        while used < budget && !self.complete() {
            let frame = self.stack.pop().unwrap();
            if frame.hi - frame.lo == 1 {
                self.catalog.hashes.push(catalog_leaf_hash(&self.catalog.entries[frame.lo]));
                self.hashes += 1;
            } else {
                let mid = frame.lo + (frame.hi - frame.lo) / 2;
                if frame.finish {
                    let right = self.catalog.hashes.len() - 1;
                    let left = right - (2 * (frame.hi - mid) - 1);
                    let digest = catalog_branch_hash(&self.catalog.entries[mid].key,
                        &self.catalog.hashes[left], &self.catalog.hashes[right]);
                    self.catalog.hashes.push(digest);
                    self.hashes += 1;
                } else {
                    assert!(self.stack.len() + 3 <= self.stack.capacity());
                    self.stack.push(Frame { finish: true, ..frame });
                    self.stack.push(Frame { lo: mid, hi: frame.hi, finish: false });
                    self.stack.push(Frame { lo: frame.lo, hi: mid, finish: false });
                }
            }
            used += 1;
            self.steps += 1;
        }
        used
    }

    pub(crate) fn finish(self) -> FullCatalog {
        assert!(self.complete());
        self.catalog
    }
}

#[cfg(test)]
#[path = "full_catalog_tests.rs"]
mod tests;
