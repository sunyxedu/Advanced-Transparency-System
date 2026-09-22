use crate::{Result, Summary, require};

#[derive(Clone, Copy)]
struct Branch<const B: usize> { summary: Summary, children: [usize; B] }

/// All checkpoints and all emitted immutable nodes. Tags occupy the low two
/// bits of a machine-word reference. No global deduplication index is hidden.
/// The same layout is used for the binary controls and mixed-radix candidates.
pub struct Archive {
    pub(crate) context: [u8; 32],
    leaves: Vec<[u8; 48]>,
    binary: Vec<Branch<2>>,
    ternary: Vec<Branch<3>>,
    pub(crate) roots: Vec<usize>,
    pub(crate) size: u64,
}
impl Archive {
    pub(crate) fn new(context: [u8; 32]) -> Self {
        Self { context, leaves: Vec::new(), binary: Vec::new(), ternary: Vec::new(), roots: Vec::new(), size: 0 }
    }
    pub fn len(&self) -> u64 { self.size }
    pub fn is_empty(&self) -> bool { self.size == 0 }
    pub fn root(&self) -> Summary { self.checkpoint(self.size).expect("current endpoint") }
    pub fn checkpoint(&self, size: u64) -> Result<Summary> {
        require(size <= self.size, "historical endpoint")?;
        if size == 0 { return Ok(Summary::empty(&self.context)); }
        Ok(self.summary(self.roots[size as usize-1]))
    }
    pub fn node_counts(&self) -> [usize; 3] { [self.leaves.len(), self.binary.len(), self.ternary.len()] }
    pub fn node_capacities(&self) -> [usize; 3] { [self.leaves.capacity(), self.binary.capacity(), self.ternary.capacity()] }
    pub fn node_bytes() -> [usize; 3] { [48, size_of::<Branch<2>>(), size_of::<Branch<3>>()] }
    pub fn node_count(&self) -> usize { self.node_counts().iter().sum() }
    pub fn internal_hashes(&self) -> u64 { (self.binary.len()+self.ternary.len()) as u64 }
    pub fn retained_payload_bytes(&self) -> usize {
        self.node_counts().iter().zip(Self::node_bytes()).map(|(n,b)| n*b).sum::<usize>()
            + self.roots.len()*size_of::<usize>()
    }
    pub fn allocated_bytes(&self) -> usize {
        self.node_capacities().iter().zip(Self::node_bytes()).map(|(n,b)| n*b).sum::<usize>()
            + self.roots.capacity()*size_of::<usize>()
    }
    #[inline]
    pub(crate) fn summary(&self, id: usize) -> Summary {
        match id & 3 {
            0 => Summary { size: 1, digest: self.leaves[id >> 2] },
            1 => self.binary[id >> 2].summary,
            2 => self.ternary[id >> 2].summary,
            _ => unreachable!("invalid node tag"),
        }
    }
    #[inline]
    pub(crate) fn children(&self, id: usize) -> &[usize] {
        match id & 3 {
            0 => &[], 1 => &self.binary[id >> 2].children, 2 => &self.ternary[id >> 2].children,
            _ => unreachable!("invalid node tag"),
        }
    }
    pub(crate) fn leaf(&mut self, record: &[u8]) -> usize {
        let id = self.leaves.len().checked_mul(4).expect("reference capacity");
        self.leaves.push(Summary::leaf(&self.context, record).digest);
        id
    }
    pub(crate) fn join(&mut self, children: &[usize]) -> usize {
        assert!(matches!(children.len(), 2 | 3));
        let mut summaries = [self.summary(children[0]); 3];
        for (i, &child) in children.iter().enumerate() { summaries[i] = self.summary(child); }
        let summary = Summary::join(&self.context, &summaries[..children.len()]).expect("bounded subtree");
        if children.len() == 2 {
            let id = self.binary.len().checked_mul(4).expect("reference capacity") | 1;
            self.binary.push(Branch { summary, children: [children[0],children[1]] });
            id
        } else {
            let id = self.ternary.len().checked_mul(4).expect("reference capacity") | 2;
            self.ternary.push(Branch { summary, children: [children[0],children[1],children[2]] });
            id
        }
    }
    pub(crate) fn branch(&mut self, left: &usize, right: &usize) -> usize { self.join(&[*left,*right]) }
}
