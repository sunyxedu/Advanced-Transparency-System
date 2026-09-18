use crate::{Result, Summary, require};

#[derive(Clone, Copy)]
pub(crate) struct Node<const B: usize> {
    pub summary: Summary,
    pub children: [usize; B],
    pub arity: u8,
}

pub struct Archive<const B: usize> {
    pub(crate) context: [u8; 32],
    pub(crate) nodes: Vec<Node<B>>,
    pub(crate) roots: Vec<usize>,
    pub(crate) size: u64,
    pub(crate) internal_hashes: u64,
}

impl<const B: usize> Archive<B> {
    pub(crate) fn new(context: [u8; 32]) -> Self {
        assert!(matches!(B, 2 | 3));
        Self { context, nodes: Vec::new(), roots: Vec::new(), size: 0, internal_hashes: 0 }
    }
    pub fn len(&self) -> u64 { self.size }
    pub fn is_empty(&self) -> bool { self.size == 0 }
    pub fn root(&self) -> Summary { self.checkpoint(self.size).expect("current endpoint") }
    pub fn checkpoint(&self, size: u64) -> Result<Summary> {
        require(size <= self.size, "historical endpoint")?;
        if size == 0 { return Ok(Summary::empty(&self.context)); }
        Ok(self.nodes[self.roots[size as usize - 1]].summary)
    }
    pub fn node_count(&self) -> usize { self.nodes.len() }
    pub fn node_bytes(&self) -> usize { size_of::<Node<B>>() }
    pub fn internal_hashes(&self) -> u64 { self.internal_hashes }
    pub fn retained_payload_bytes(&self) -> usize {
        self.nodes.len() * size_of::<Node<B>>() + self.roots.len() * size_of::<usize>()
    }
    pub fn allocated_bytes(&self) -> usize {
        self.nodes.capacity() * size_of::<Node<B>>() + self.roots.capacity() * size_of::<usize>()
    }
    pub(crate) fn leaf(&mut self, record: &[u8]) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node { summary: Summary::leaf(&self.context, record), children: [0; B], arity: 0 });
        id
    }
    pub(crate) fn join(&mut self, children: &[usize]) -> usize {
        assert!((2..=B).contains(&children.len()));
        let mut summaries = [self.nodes[children[0]].summary; B];
        let mut ids = [0; B];
        for (i, &child) in children.iter().enumerate() {
            summaries[i] = self.nodes[child].summary;
            ids[i] = child;
        }
        let summary = Summary::join(&self.context, &summaries[..children.len()]).expect("bounded subtree");
        let id = self.nodes.len();
        self.nodes.push(Node { summary, children: ids, arity: children.len() as u8 });
        self.internal_hashes += 1;
        id
    }
    pub(crate) fn branch(&mut self, left: &usize, right: &usize) -> usize {
        self.join(&[*left, *right])
    }
}
