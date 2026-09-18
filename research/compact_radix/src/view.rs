//! Query-local shapes. Physical mountain availability and structural equality
//! are separate: an explicit bagging join can have a perfect shape before that
//! mountain's delayed archive slot is available.
use crate::{CAPACITY, CompactArchive, Program, Result, Summary, require, program::Instruction};
use std::collections::HashMap;

#[derive(Clone, Copy)]
pub(crate) struct Node<const B: usize> {
    pub start: u64,
    pub size: u64,
    shape: usize,
    perfect: Option<usize>,
    children: Option<[usize; B]>,
    arity: usize,
    cached: Option<Summary>,
}
pub(crate) struct View<const B: usize> {
    pub nodes: Vec<Node<B>>,
    shapes: HashMap<(usize,usize),usize>,
    powers: Vec<u64>,
    delays: Vec<u64>,
}
pub(crate) struct CutPlan {
    pub cut: Vec<usize>,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub splits: usize,
}

impl<const B: usize> View<B> {
    pub fn new() -> Self {
        assert!(matches!(B, 2 | 3));
        let mut powers = vec![1u64];
        let mut delays = vec![0u64];
        while let Some(power) = powers.last().unwrap().checked_mul(B as u64) {
            let h = powers.len();
            delays.push(if h == 1 { 0 } else { delays[h-1]*B as u64+1 });
            powers.push(power);
        }
        Self { nodes: Vec::new(), shapes: HashMap::new(), powers, delays }
    }
    fn perfect(&mut self, start: u64, h: usize) -> usize {
        let id = self.nodes.len();
        self.nodes.push(Node { start, size: self.powers[h], shape: h, perfect: Some(h),
            children: None, arity: 0, cached: None });
        id
    }
    fn join(&mut self, a: usize, b: usize) -> Result<usize> {
        let left = self.nodes[a]; let right = self.nodes[b];
        require(left.start.checked_add(left.size) == Some(right.start), "nonadjacent shape children")?;
        let size = left.size.checked_add(right.size).ok_or("shape size overflow")?;
        let shape = if B == 2 && left.shape < 64 && left.shape == right.shape {
            left.shape+1
        } else {
            let next = 64+self.shapes.len();
            *self.shapes.entry((left.shape,right.shape)).or_insert(next)
        };
        let mut children = [0; B]; children[0] = a; children[1] = b;
        let id = self.nodes.len();
        self.nodes.push(Node { start: left.start, size, shape, perfect: None,
            children: Some(children), arity: 2, cached: None });
        Ok(id)
    }
    fn bag(&mut self, inputs: &[usize], program: &Program) -> Result<usize> {
        require(!inputs.is_empty() && inputs.len() <= program.capacity(), "shape input capacity")?;
        let (end, root) = program.shape_steps(inputs.len());
        let mut registers = Vec::with_capacity(end);
        let mut at = 0;
        for instruction in &program.code[..end] {
            let node = match *instruction {
                Instruction::Input => { let id = inputs[at]; at += 1; id },
                Instruction::Join(a,b) => self.join(registers[a],registers[b])?,
            };
            registers.push(node);
        }
        require(at == inputs.len(), "shape program coverage")?;
        Ok(registers[root])
    }
    fn completed(&self, size: u64, h: usize) -> u64 {
        self.powers.get(h).map_or(0,|&power| size.saturating_sub(self.delays[h])/power)
    }
    pub fn root(&mut self, size: u64, program: &Program) -> Result<usize> {
        require(size > 0 && size <= CAPACITY, "shape endpoint")?;
        let counts: Vec<_> = (0..self.powers.len()).map(|h| {
            self.completed(size,h)-B as u64*self.completed(size,h+1)
        }).collect();
        let mut peaks = Vec::new();
        let mut start = 0;
        for h in (0..counts.len()).rev() {
            require(counts[h] <= B as u64, "shape mountain count")?;
            for _ in 0..counts[h] {
                peaks.push((h,self.perfect(start,h)));
                start += self.powers[h];
            }
        }
        require(start == size, "shape source coverage")?;
        let mut ranges = Vec::new();
        let mut current = vec![peaks[0].1];
        let mut run = 1;
        for i in 1..peaks.len() {
            let gap = peaks[i-1].0-peaks[i].0;
            require(gap <= 2, "shape height gap")?;
            if gap == 2 || run == B {
                ranges.push(self.bag(&current,program)?);
                current.clear();
            }
            run = if gap == 0 { run+1 } else { 1 };
            current.push(peaks[i].1);
        }
        ranges.push(self.bag(&current,program)?);
        self.bag(&ranges,program)
    }
    pub fn children(&mut self, id: usize) -> Result<Vec<usize>> {
        let node = self.nodes[id];
        require(node.size > 1, "cannot open a source leaf")?;
        if let Some(children) = node.children { return Ok(children[..node.arity].to_vec()); }
        let h = node.perfect.ok_or("missing shape children")?;
        require(h > 0, "zero-height branch")?;
        let mut children = [0; B];
        let width = self.powers[h-1];
        for (i, child) in children.iter_mut().enumerate() {
            *child = self.perfect(node.start+i as u64*width,h-1);
        }
        self.nodes[id].children = Some(children);
        self.nodes[id].arity = B;
        Ok(children.to_vec())
    }
    pub fn summary(&mut self, id: usize, archive: &CompactArchive<B>, endpoint: u64) -> Result<Summary> {
        let node = self.nodes[id];
        if let Some(value) = node.cached { return Ok(value); }
        let value = if let Some(h) = node.perfect {
            archive.perfect(node.start,h,endpoint)?
        } else {
            let children = self.children(id)?;
            let values: Vec<_> = children.into_iter().map(|child| self.summary(child,archive,endpoint)).collect::<Result<_>>()?;
            Summary::join(&archive.context,&values)?
        };
        self.nodes[id].cached = Some(value);
        Ok(value)
    }
    fn same(&self, a: usize, b: usize) -> bool {
        let a = self.nodes[a]; let b = self.nodes[b];
        (a.start,a.size,a.shape) == (b.start,b.size,b.shape)
    }
    fn split(&mut self, stack: &mut Vec<usize>) -> Result<()> {
        let id = stack.pop().ok_or("empty cut frontier")?;
        stack.extend(self.children(id)?.into_iter().rev());
        Ok(())
    }
    fn close(&mut self, id: usize, cut: &[usize], at: &mut usize, program: &mut Vec<u8>) -> Result<()> {
        if cut.get(*at).is_some_and(|&node| self.same(id,node)) {
            program.push(0); *at += 1; return Ok(());
        }
        let children = self.children(id)?;
        for &child in &children { self.close(child,cut,at,program)?; }
        program.push(children.len() as u8);
        Ok(())
    }
    pub fn cut(&mut self, old: usize, new: usize) -> Result<CutPlan> {
        require(self.nodes[old].size < self.nodes[new].size, "cut endpoint order")?;
        let mut a = vec![old]; let mut b = vec![new];
        let mut plan = CutPlan { cut: Vec::new(), old: Vec::new(), new: Vec::new(), splits: 0 };
        while let Some(&x) = a.last() {
            let y = *b.last().ok_or("incomplete new frontier")?;
            require(self.nodes[x].start == self.nodes[y].start, "unaligned cut frontiers")?;
            if self.same(x,y) { plan.cut.push(x); a.pop(); b.pop(); }
            else {
                if self.nodes[x].size >= self.nodes[y].size { self.split(&mut a)?; }
                else { self.split(&mut b)?; }
                plan.splits += 1;
            }
        }
        let count = plan.cut.len();
        plan.cut.extend(b.into_iter().rev());
        let mut at = 0;
        self.close(old,&plan.cut[..count],&mut at,&mut plan.old)?;
        require(at == count, "old shape closing coverage")?;
        at = 0;
        self.close(new,&plan.cut,&mut at,&mut plan.new)?;
        require(at == plan.cut.len(), "new shape closing coverage")?;
        Ok(plan)
    }
}
