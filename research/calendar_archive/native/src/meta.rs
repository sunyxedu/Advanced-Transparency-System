//! Public short MMB programs, compiled using the frozen counter topology.
use crate::Mode;
use std::collections::HashMap;

const INPUT:u16=u16::MAX;
#[derive(Clone,Copy,Debug)]
pub(crate) struct Code {
    pub left:u16,pub right:u16,pub first:u8,pub last:u8,pub activation:u8,pub ordinal:u8,
}
impl Code { pub fn is_input(self) -> bool { self.left==INPUT } }
#[derive(Clone,Copy,Default)]
pub(crate) struct Step { pub end:u16,pub root:u16 }
pub(crate) struct Program { pub code:Vec<Code>,pub steps:Vec<Step>,pub max_joins:usize }
struct Compiler { pairs:Vec<Option<(usize,usize)>>,known:HashMap<(usize,usize),usize>,compiled:Vec<Option<u16>> }
impl Compiler {
    fn input(&mut self,pc:u16) -> usize {
        let i=self.pairs.len(); self.pairs.push(None); self.compiled.push(Some(pc)); i
    }
    fn join(&mut self,a:usize,b:usize) -> usize {
        if let Some(&i)=self.known.get(&(a,b)) { return i; }
        let i=self.pairs.len(); self.known.insert((a,b),i); self.pairs.push(Some((a,b))); self.compiled.push(None); i
    }
    fn emit(&mut self,i:usize,code:&mut Vec<Code>,count:usize,begin:usize) -> u16 {
        if let Some(pc)=self.compiled[i] { return pc; }
        let (a,b)=self.pairs[i].unwrap();
        let left=self.emit(a,code,count,begin); let right=self.emit(b,code,count,begin);
        let x=code[left as usize]; let y=code[right as usize]; assert_eq!(x.last+1,y.first);
        let pc=u16::try_from(code.len()).unwrap();
        code.push(Code { left,right,first:x.first,last:y.last,activation:count as u8,ordinal:(code.len()-begin-1) as u8 });
        self.compiled[i]=Some(pc); pc
    }
}
impl Program {
    pub fn new(mode:Mode) -> Self {
        let mut result=Self { code:Vec::new(),steps:vec![Step::default()],max_joins:0 };
        let mut c=Compiler { pairs:Vec::new(),known:HashMap::new(),compiled:Vec::new() };
        let mut peaks:Vec<(u32,usize)>=Vec::new(); let mut flat=None; let mut previous_plain=None;
        for count in 1..=128usize {
            let begin=result.code.len();
            result.code.push(Code { left:INPUT,right:INPUT,first:(count-1) as u8,last:(count-1) as u8,activation:count as u8,ordinal:u8::MAX });
            let leaf=c.input(begin as u16);
            if mode==Mode::Flat || mode==Mode::Nested8 && count<=8 { flat=Some(flat.map_or(leaf,|a|c.join(a,leaf))); }
            peaks.push((0,leaf));
            if let Some(i)=(1..peaks.len()).rev().find(|&i|peaks[i-1].0==peaks[i].0) {
                let right=peaks.remove(i); peaks[i-1]=(right.0+1,c.join(peaks[i-1].1,right.1));
            }
            let mut ranges=Vec::new(); let mut current=peaks[0].1;
            for i in 1..peaks.len() {
                if peaks[i-1].0-peaks[i].0==2 || i>1 && peaks[i-2].0==peaks[i-1].0 {
                    ranges.push(current); current=peaks[i].1;
                } else { current=c.join(current,peaks[i].1); }
            }
            ranges.push(current); let mut root=ranges[0];
            for &range in &ranges[1..] { root=c.join(root,range); }
            if mode==Mode::Flat || mode==Mode::Nested8 && count<=8 { root=flat.unwrap(); }
            let plain=root;
            if mode==Mode::Buffered { root=previous_plain.map_or(leaf,|a|c.join(a,leaf)); }
            previous_plain=Some(plain);
            let pc=c.emit(root,&mut result.code,count,begin);
            result.max_joins=result.max_joins.max(result.code.len()-begin-1);
            result.steps.push(Step { end:result.code.len() as u16,root:pc });
        }
        result
    }
    pub fn heap_bytes(&self) -> usize { self.code.capacity()*size_of::<Code>()+self.steps.capacity()*size_of::<Step>() }
}
