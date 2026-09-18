//! Delayed merging and double bagging follow Cevallos--Hambrock--Stewart MMB.
//! Every computed hash now names an immutable size-bound node. This retains the
//! historical bagging nodes as well as mountains; it is a space/time tradeoff.
use crate::{Algorithm, Result, Summary, require};
type Hash = usize;
#[derive(Clone, Copy)]
pub(crate) struct Node<A: Algorithm> {
    pub summary: Summary<A>,
    pub children: Option<(usize, usize)>,
}
#[derive(Clone, Copy)]
struct Peak {
    hash: Hash,
    height: u32,
    prev: Option<usize>,
    range: usize,
    range_hash: Hash,
}

#[derive(Clone, Copy)]
struct Range {
    prev: Option<usize>,
    last_peak: usize,
    belt_hash: Hash,
}

struct Arena<T> {
    slots: Vec<Option<T>>,
    free: Vec<usize>,
}

impl<T> Default for Arena<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            free: Vec::new(),
        }
    }
}

impl<T> Arena<T> {
    fn insert(&mut self, value: T) -> usize {
        if let Some(index) = self.free.pop() {
            self.slots[index] = Some(value);
            index
        } else {
            self.slots.push(Some(value));
            self.slots.len() - 1
        }
    }

    fn get(&self, index: usize) -> &T {
        self.slots[index].as_ref().expect("live arena entry")
    }

    fn get_mut(&mut self, index: usize) -> &mut T {
        self.slots[index].as_mut().expect("live arena entry")
    }

    fn remove(&mut self, index: usize) -> T {
        let value = self.slots[index].take().expect("live arena entry");
        self.free.push(index);
        value
    }

    fn live(&self) -> usize {
        self.slots.len() - self.free.len()
    }

    fn allocated_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<Option<T>>() + self.free.capacity() * size_of::<usize>()
    }
}

#[derive(Default)]
pub struct Belt<A: Algorithm> {
    pub(crate) context: [u8; 32],
    pub(crate) nodes: Vec<Node<A>>,
    pub(crate) roots: Vec<usize>,
    pub(crate) size: u64,
    peaks: Arena<Peak>,
    ranges: Arena<Range>,
    head: Option<usize>,
    last_range: Option<usize>,
    pairs: Vec<usize>,
    internal_hashes: u64,
    max_append_hashes: u64,
}

impl<A: Algorithm> Belt<A> {
    pub fn new(context: [u8; 32]) -> Self {
        Self {
            context,
            ..Self::default()
        }
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
    pub fn checkpoint(&self, size: u64) -> Result<Summary<A>> {
        require(size <= self.size, "historical endpoint")?;
        if size == 0 {
            return Ok(Summary::empty(&self.context));
        }
        Ok(self.nodes[self.roots[size as usize - 1]].summary)
    }
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }
    pub fn retained_payload_bytes(&self) -> usize {
        self.nodes.len() * size_of::<Node<A>>() + self.roots.len() * size_of::<usize>()
    }
    pub fn allocated_bytes(&self) -> usize {
        self.nodes.capacity() * size_of::<Node<A>>()
            + self.roots.capacity() * size_of::<usize>()
            + self.manager_allocated_bytes()
    }
    pub fn len(&self) -> u64 {
        self.size
    }

    pub fn root(&self) -> Summary<A> {
        self.checkpoint(self.size).expect("current endpoint")
    }
    pub fn manager_allocated_bytes(&self) -> usize {
        self.peaks.allocated_bytes()
            + self.ranges.allocated_bytes()
            + self.pairs.capacity() * size_of::<usize>()
    }

    pub fn peak_count(&self) -> usize {
        self.peaks.live()
    }

    pub fn range_count(&self) -> usize {
        self.ranges.live()
    }

    pub fn internal_hashes(&self) -> u64 {
        self.internal_hashes
    }

    pub fn max_append_hashes(&self) -> u64 {
        self.max_append_hashes
    }

    pub(crate) fn branch(&mut self, left: &Hash, right: &Hash) -> Hash {
        self.internal_hashes += 1;
        let summary = Summary::join(
            &self.context,
            self.nodes[*left].summary,
            self.nodes[*right].summary,
        )
        .expect("bounded manager subtree");
        let id = self.nodes.len();
        self.nodes.push(Node {
            summary,
            children: Some((*left, *right)),
        });
        id
    }
    pub(crate) fn leaf(&mut self, record: &[u8]) -> Hash {
        let id = self.nodes.len();
        self.nodes.push(Node {
            summary: Summary::leaf(&self.context, record),
            children: None,
        });
        id
    }
    fn split_after(&self, left: usize, right_height: u32) -> bool {
        let peak = self.peaks.get(left);
        peak.height - right_height == 2
            || peak
                .prev
                .is_some_and(|p| self.peaks.get(p).height == peak.height)
    }

    fn refresh_range(&mut self, peak: usize) {
        let node = *self.peaks.get(peak);
        let range_hash = match node.prev {
            Some(prev) if self.peaks.get(prev).range == node.range => {
                let left = self.peaks.get(prev).range_hash;
                self.branch(&left, &node.hash)
            }
            _ => node.hash,
        };
        self.peaks.get_mut(peak).range_hash = range_hash;
        self.ranges.get_mut(node.range).last_peak = peak;
    }

    fn refresh_belt(&mut self, range: usize) {
        let node = *self.ranges.get(range);
        let right = self.peaks.get(node.last_peak).range_hash;
        let belt_hash = match node.prev {
            Some(prev) => {
                let left = self.ranges.get(prev).belt_hash;
                self.branch(&left, &right)
            }
            None => right,
        };
        self.ranges.get_mut(range).belt_hash = belt_hash;
    }

    /// Constant many logical operations and <=5 internal hashes per append.
    /// Vec allocation and the hash archive's growth have amortized costs.
    pub fn append(&mut self, record: &[u8]) -> Result<()> {
        let size = self
            .size
            .checked_add(1)
            // Bound the archive index and the <=5-per-append hash counter too.
            .filter(|n| *n < u64::MAX / 8)
            .ok_or("belt benchmark size limit")?;
        let before = self.internal_hashes;
        let leaf_hash = self.leaf(record);
        let leaf = self.peaks.insert(Peak {
            hash: leaf_hash,
            height: 0,
            prev: self.head,
            range: usize::MAX,
            range_hash: leaf_hash,
        });
        let range = match self.head {
            Some(prev) if !self.split_after(prev, 0) => self.peaks.get(prev).range,
            _ => self.ranges.insert(Range {
                prev: self.last_range,
                last_peak: leaf,
                belt_hash: leaf_hash,
            }),
        };
        self.peaks.get_mut(leaf).range = range;
        self.last_range = Some(range);
        if self.head.is_some_and(|p| self.peaks.get(p).height == 0) {
            self.pairs.push(leaf);
        }
        self.head = Some(leaf);

        let merged = self.pairs.pop();
        if let Some(right) = merged {
            let old = *self.peaks.get(right);
            let left_id = old.prev.expect("merge has left child");
            let left = self.peaks.remove(left_id);
            debug_assert_eq!(left.height, old.height);
            debug_assert_eq!(left.range, old.range);
            let merged_hash = self.branch(&left.hash, &old.hash);
            {
                let parent = self.peaks.get_mut(right);
                parent.hash = merged_hash;
                parent.height += 1;
                parent.prev = left.prev;
            }

            if let Some(prev) = left.prev {
                let height = self.peaks.get(right).height;
                let left_range = self.peaks.get(prev).range;
                if left_range != old.range && !self.split_after(prev, height) {
                    // A two-peak range has collapsed into one peak and now joins
                    // its left range. No surviving prefix inside it needs work.
                    self.peaks.get_mut(right).range = left_range;
                    if self.last_range == Some(old.range) {
                        self.last_range = Some(left_range);
                    } else {
                        let last = self.last_range.expect("nonempty belt");
                        debug_assert_eq!(self.ranges.get(last).prev, Some(old.range));
                        self.ranges.get_mut(last).prev = Some(left_range);
                    }
                    self.ranges.remove(old.range);
                }
                if self.peaks.get(prev).height == height {
                    self.pairs.push(right);
                }
            }
            self.refresh_range(right);
        }
        if merged != Some(leaf) {
            self.refresh_range(leaf);
        }
        let last = self.last_range.expect("nonempty belt");
        if let Some(merged) = merged {
            let range = self.peaks.get(merged).range;
            if range != last {
                debug_assert_eq!(self.ranges.get(last).prev, Some(range));
                self.refresh_belt(range);
            }
        }
        self.refresh_belt(last);
        self.size = size;
        self.roots.push(self.ranges.get(last).belt_hash);
        let cost = self.internal_hashes - before;
        self.max_append_hashes = self.max_append_hashes.max(cost);
        debug_assert!(cost <= 5);
        Ok(())
    }
}
