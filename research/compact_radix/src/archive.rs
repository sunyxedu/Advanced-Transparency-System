use crate::{Program, Result, Summary, require, view::View};
use std::sync::Arc;

pub struct CompactArchive<const B: usize> {
    pub(crate) context: [u8; 32],
    levels: Vec<Vec<[u8; 48]>>,
    pub(crate) powers: Vec<u64>,
    pub(crate) delays: Vec<u64>,
    pub(crate) size: u64,
    pub(crate) current: Summary,
    pub(crate) program: Arc<Program>,
    internal_hashes: u64,
}
impl<const B: usize> CompactArchive<B> {
    pub(crate) fn new(context: [u8; 32], program: Arc<Program>) -> Self {
        assert!(matches!(B, 2 | 3));
        let mut powers = vec![1u64];
        let mut delays = vec![0u64];
        while let Some(power) = powers.last().unwrap().checked_mul(B as u64) {
            let height = powers.len();
            delays.push(if height == 1 { 0 } else { delays[height-1]*B as u64+1 });
            powers.push(power);
        }
        Self { context, levels: vec![Vec::new(); powers.len()], powers, delays,
            size: 0, current: Summary::empty(&context), program, internal_hashes: 0 }
    }
    pub fn len(&self) -> u64 { self.size }
    pub fn is_empty(&self) -> bool { self.size == 0 }
    pub fn root(&self) -> Summary { self.current }
    pub fn internal_hashes(&self) -> u64 { self.internal_hashes }
    pub fn retained_hashes(&self) -> usize { self.levels.iter().map(Vec::len).sum() }
    pub fn retained_payload_bytes(&self) -> usize { 48*self.retained_hashes() }
    pub fn allocated_bytes(&self) -> usize {
        self.levels.iter().map(|v| v.capacity()*48).sum::<usize>()
            + self.levels.capacity()*size_of::<Vec<[u8;48]>>()
            + (self.powers.capacity()+self.delays.capacity())*size_of::<u64>()
    }
    pub(crate) fn leaf(&mut self, record: &[u8]) -> Summary {
        let value = Summary::leaf(&self.context, record);
        self.levels[0].push(value.digest);
        value
    }
    pub(crate) fn bag(&mut self, children: &[Summary]) -> Summary {
        self.internal_hashes += 1;
        Summary::join(&self.context, children).expect("bounded manager subtree")
    }
    pub(crate) fn mountain(&mut self, height: usize, children: &[Summary]) -> Summary {
        let value = self.bag(children);
        assert_eq!(value.size, self.powers[height]);
        let birth = self.size+1;
        let start = birth-self.delays[height]-value.size;
        assert_eq!(start % value.size, 0);
        assert_eq!(self.levels[height].len() as u64, start/value.size);
        self.levels[height].push(value.digest);
        value
    }
    pub(crate) fn perfect(&self, start: u64, height: usize, endpoint: u64) -> Result<Summary> {
        let size = *self.powers.get(height).ok_or("mountain height")?;
        require(start % size == 0, "mountain alignment")?;
        let birth = start.checked_add(size).and_then(|x| x.checked_add(self.delays[height])).ok_or("mountain birth overflow")?;
        require(birth <= endpoint && endpoint <= self.size, "unavailable historical mountain")?;
        let digest = *self.levels[height].get((start/size) as usize).ok_or("mountain archive address")?;
        Ok(Summary { size, digest })
    }
    pub fn checkpoint(&self, size: u64) -> Result<Summary> {
        require(size <= self.size, "historical endpoint")?;
        if size == self.size { return Ok(self.current); }
        if size == 0 { return Ok(Summary::empty(&self.context)); }
        let mut view = View::<B>::new();
        let root = view.root(size, &self.program)?;
        view.summary(root, self, size)
    }
}
