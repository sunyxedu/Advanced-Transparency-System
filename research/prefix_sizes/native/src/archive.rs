use crate::{Mode, Result, Summary, Verifier, require};

#[derive(Clone, Copy)]
struct Branch<const B: usize> { summary: Summary, children: [usize; B] }

/// Every emitted node and historical raw-root reference is retained, including
/// transient duplicates. Four separate packed pools use two-bit references.
pub struct Archive {
    pub(crate) context: [u8; 32],
    radix: usize,
    levels: usize,
    mode: Mode,
    leaves: Vec<[u8; 48]>,
    binary: Vec<Branch<2>>,
    ternary: Vec<Branch<3>>,
    quaternary: Vec<Branch<4>>,
    pub(crate) roots: Vec<usize>,
    pub(crate) size: u64,
    current: Summary,
}
impl Archive {
    pub(crate) fn new(context: [u8; 32], radix: usize, levels: usize, mode: Mode) -> Self {
        let current = Summary::empty(&context).wrap(&context,radix,levels,mode).expect("valid configuration");
        Self { context, radix, levels, mode, leaves: Vec::new(), binary: Vec::new(), ternary: Vec::new(),
            quaternary: Vec::new(), roots: Vec::new(), size: 0, current }
    }
    pub fn verifier(&self) -> Verifier { Verifier::new(self.context,self.radix,self.levels,self.mode) }
    pub fn len(&self) -> u64 { self.size }
    pub fn is_empty(&self) -> bool { self.size == 0 }
    pub fn root(&self) -> Summary { self.current }
    pub fn checkpoint(&self, size: u64) -> Result<Summary> {
        require(size <= self.size,"historical endpoint")?;
        if size == self.size { return Ok(self.current); }
        let raw = if size == 0 { Summary::empty(&self.context) }
                  else { self.summary(self.roots[size as usize-1]) };
        raw.wrap(&self.context,self.radix,self.levels,self.mode)
    }
    pub(crate) fn publish(&mut self, id: usize, size: u64) {
        let raw = self.summary(id);
        assert_eq!(raw.size,size);
        self.current = raw.wrap(&self.context,self.radix,self.levels,self.mode).expect("bounded checkpoint");
        self.size = size; self.roots.push(id);
    }
    pub fn node_counts(&self) -> [usize; 4] { [self.leaves.len(),self.binary.len(),self.ternary.len(),self.quaternary.len()] }
    pub fn node_capacities(&self) -> [usize; 4] { [self.leaves.capacity(),self.binary.capacity(),self.ternary.capacity(),self.quaternary.capacity()] }
    pub fn node_bytes() -> [usize; 4] { [48,size_of::<Branch<2>>(),size_of::<Branch<3>>(),size_of::<Branch<4>>()] }
    pub fn node_count(&self) -> usize { self.node_counts().iter().sum() }
    pub fn internal_hashes(&self) -> u64 { (self.binary.len()+self.ternary.len()+self.quaternary.len()) as u64 }
    pub fn internal_blocks(&self) -> u64 { (self.binary.len()+2*(self.ternary.len()+self.quaternary.len())) as u64 }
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
            3 => self.quaternary[id >> 2].summary,
            _ => unreachable!(),
        }
    }
    #[inline]
    pub(crate) fn children(&self, id: usize) -> &[usize] {
        match id & 3 {
            0 => &[], 1 => &self.binary[id >> 2].children, 2 => &self.ternary[id >> 2].children,
            3 => &self.quaternary[id >> 2].children, _ => unreachable!(),
        }
    }
    pub(crate) fn leaf(&mut self, record: &[u8]) -> usize {
        let id = self.leaves.len().checked_mul(4).expect("reference capacity");
        self.leaves.push(Summary::leaf(&self.context,record).digest); id
    }
    pub(crate) fn join(&mut self, children: &[usize]) -> usize {
        assert!((2..=4).contains(&children.len()));
        let mut summaries = [self.summary(children[0]); 4];
        for (i,&child) in children.iter().enumerate() { summaries[i] = self.summary(child); }
        let summary = Summary::join(&summaries[..children.len()]).expect("bounded subtree");
        match children.len() {
            2 => {
                let id = self.binary.len().checked_mul(4).expect("reference capacity") | 1;
                self.binary.push(Branch { summary, children: children.try_into().unwrap() }); id
            }
            3 => {
                let id = self.ternary.len().checked_mul(4).expect("reference capacity") | 2;
                self.ternary.push(Branch { summary, children: children.try_into().unwrap() }); id
            }
            4 => {
                let id = self.quaternary.len().checked_mul(4).expect("reference capacity") | 3;
                self.quaternary.push(Branch { summary, children: children.try_into().unwrap() }); id
            }
            _ => unreachable!(),
        }
    }
    pub(crate) fn branch(&mut self, left: &usize, right: &usize) -> usize { self.join(&[*left,*right]) }
}
