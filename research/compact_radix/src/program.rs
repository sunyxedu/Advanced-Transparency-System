//! Compile short MMB input histories into straight-line hash programs.
//! Truncating an input stack changes just a length; stale registers may be
//! reused only when their immutable node has exactly the required children.
use crate::{CompactArchive, Summary};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
pub(crate) enum Instruction {
    Input,
    Join(usize, usize),
}

#[derive(Clone, Copy, Default, Debug)]
struct Step {
    end: usize,
    root: usize,
}

#[derive(Debug)]
pub struct Program {
    pub(crate) code: Vec<Instruction>,
    steps: Vec<Step>,
    max_joins: usize,
    flat_prefix: usize,
}

struct Compiler {
    pairs: Vec<Option<(usize,usize)>>,
    known: HashMap<(usize,usize),usize>,
    compiled: Vec<Option<usize>>,
}
impl Compiler {
    fn input(&mut self, code_id: usize) -> usize {
        let id=self.pairs.len(); self.pairs.push(None); self.compiled.push(Some(code_id)); id
    }
    fn join(&mut self, a:usize,b:usize) -> usize {
        if let Some(&id)=self.known.get(&(a,b)) { return id; }
        let id=self.pairs.len(); self.pairs.push(Some((a,b))); self.compiled.push(None);
        self.known.insert((a,b),id); id
    }
    fn emit(&mut self, id:usize, code:&mut Vec<Instruction>) -> usize {
        if let Some(at)=self.compiled[id] { return at; }
        let (a,b)=self.pairs[id].unwrap();
        let left=self.emit(a,code); let right=self.emit(b,code);
        let at=code.len(); code.push(Instruction::Join(left,right));
        self.compiled[id]=Some(at); at
    }
}

impl Program {
    /// 128 handles both radix profiles under the declared source capacity.
    /// Initialization is explicit and shared, independent of record contents.
    pub fn new(capacity: usize) -> Self {
        Self::with_flat_prefix(capacity,0)
    }
    /// A fixed small-case threshold; it is part of the deterministic topology.
    pub fn with_flat_prefix(capacity:usize,flat_prefix:usize) -> Self {
        assert!((1..=128).contains(&capacity));
        assert!(flat_prefix<=capacity && flat_prefix<=8);
        let mut out = Self { code: Vec::new(), steps: vec![Step::default()],max_joins:0,flat_prefix };
        let mut symbols=Compiler {pairs:Vec::new(),known:HashMap::new(),compiled:Vec::new()};
        let mut peaks: Vec<(u32, usize)> = Vec::new();
        let mut flat=None;
        for count in 1..=capacity {
            let before = out.code.len();
            out.code.push(Instruction::Input);
            let leaf = symbols.input(before);
            if count<=flat_prefix { flat=Some(flat.map_or(leaf,|a|symbols.join(a,leaf))); }
            peaks.push((0, leaf));
            if let Some(i) = (1..peaks.len()).rev().find(|&i| peaks[i-1].0 == peaks[i].0) {
                let right = peaks.remove(i);
                peaks[i-1] = (right.0+1, symbols.join(peaks[i-1].1, right.1));
            }
            let mut ranges = Vec::new();
            let mut current = peaks[0].1;
            for i in 1..peaks.len() {
                let split = peaks[i-1].0 - peaks[i].0 == 2
                    || (i > 1 && peaks[i-2].0 == peaks[i-1].0);
                if split {
                    ranges.push(current);
                    current = peaks[i].1;
                } else {
                    current = symbols.join(current, peaks[i].1);
                }
            }
            ranges.push(current);
            let mut root = ranges[0];
            for &range in &ranges[1..] {
                root = symbols.join(root, range);
            }
            if count<=flat_prefix { root=flat.unwrap(); }
            let root=symbols.emit(root,&mut out.code);
            let joins=out.code.len()-before-1;
            assert!(joins <= 5*(flat_prefix+1));
            out.max_joins=out.max_joins.max(joins);
            out.steps.push(Step { end: out.code.len(), root });
        }
        out
    }
    /// Forward folds at every input length, for the original bagging comparator.
    pub fn flat(capacity: usize) -> Self {
        assert!((1..=128).contains(&capacity));
        let mut out = Self { code: Vec::new(), steps: vec![Step::default()], max_joins: 1, flat_prefix: capacity };
        let mut root = 0;
        for count in 1..=capacity {
            let input = out.code.len();
            out.code.push(Instruction::Input);
            if count > 1 {
                out.code.push(Instruction::Join(root,input));
                root = out.code.len()-1;
            }
            out.steps.push(Step { end: out.code.len(), root });
        }
        out
    }
    pub(crate) fn shape_steps(&self, inputs: usize) -> (usize, usize) {
        (self.steps[inputs].end, self.steps[inputs].root)
    }
    pub fn allocated_bytes(&self) -> usize {
        self.code.capacity()*size_of::<Instruction>() + self.steps.capacity()*size_of::<Step>()
    }
    pub fn capacity(&self) -> usize { self.steps.len()-1 }
    pub fn max_joins(&self) -> usize { self.max_joins }
    pub fn flat_prefix(&self) -> usize { self.flat_prefix }
}

#[derive(Clone, Copy)]
struct Cell {
    value: Summary,
    children: Option<[Summary; 2]>,
}
#[derive(Default)]
pub(crate) struct Stack {
    inputs: usize,
    registers: Vec<Cell>,
}
impl Stack {
    pub(crate) fn len(&self) -> usize { self.inputs }
    pub(crate) fn truncate(&mut self, size: usize) {
        assert!(size <= self.inputs);
        self.inputs = size;
    }
    pub(crate) fn root(&self, program: &Program) -> Summary {
        assert!(self.inputs > 0);
        self.registers[program.steps[self.inputs].root].value
    }
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.registers.capacity()*size_of::<Cell>()
    }
    pub(crate) fn append<const B: usize>(&mut self, program: &Program, log: &mut CompactArchive<B>, input: Summary) {
        assert!(self.inputs < program.capacity());
        let begin = program.steps[self.inputs].end;
        let end = program.steps[self.inputs+1].end;
        for at in begin..end {
            let cell = match program.code[at] {
                Instruction::Input => Cell { value: input, children: None },
                Instruction::Join(a,b) => {
                    let children = [self.registers[a].value, self.registers[b].value];
                    match self.registers.get(at) {
                        Some(old) if old.children == Some(children) => *old,
                        _ => Cell { value: log.bag(&children), children: Some(children) },
                    }
                }
            };
            if at == self.registers.len() { self.registers.push(cell); }
            else { self.registers[at] = cell; }
        }
        self.inputs += 1;
    }
}
