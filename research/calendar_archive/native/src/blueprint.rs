use crate::{Mode,Select,RangeState,range_at,range_mask,first_changed};
use crate::geometry::{Thresholds,NONE};
use crate::meta::Program;
use std::collections::{HashMap,HashSet};

#[inline]
pub(crate) fn physical_symbol(height:u32,index:u64) -> u64 { ((2*index+1)<<height)<<1 }
#[inline]
pub(crate) fn coordinate(symbol:u64) -> (u32,u64) {
    assert!(symbol!=0 && symbol&1==0); let value=symbol>>1; let height=value.trailing_zeros();
    (height,value>>(height+1))
}
#[derive(Clone,Copy)]
pub(crate) struct Call { pub left:u64,pub right:u64,pub result:u64 }
#[derive(Clone,Copy)]
pub(crate) struct Stage { pub begin:u16,pub end:u16,pub root:u64 }
#[derive(Clone,Copy)]
pub(crate) struct Meta {
    pub left:u64,pub right:u64,pub size:u64,pub stage:u16,pub row:u16,pub ordinal:u8,
}
pub(crate) struct Template {
    pub height:u32,pub meta:Vec<Meta>,pub stages:Vec<Stage>,pub calls:Vec<Call>,
    pub max_calls:usize,pub values:Vec<u64>,
}
struct Builder {
    meta:Vec<Meta>,starts:Vec<u64>,calls:Vec<Call>,
    known:HashMap<(u64,u64),u64>,available:HashSet<u64>,
}
impl Builder {
    fn interval(&self,symbol:u64) -> (u64,u64) {
        if symbol&1==0 { let (h,i)=coordinate(symbol); (i<<h,1u64<<h) }
        else { let i=(symbol>>1) as usize; (self.starts[i],self.meta[i].size) }
    }
    fn join(&mut self,left:u64,right:u64,stage:usize,begin:usize) -> u64 {
        if left&1==0 && right&1==0 {
            let (a,i)=coordinate(left); let (b,j)=coordinate(right);
            if a==b && i&1==0 && j==i+1 {
                let result=physical_symbol(a+1,i>>1);
                if self.available.insert(result) { self.calls.push(Call { left,right,result }); }
                return result;
            }
        }
        if let Some(&result)=self.known.get(&(left,right)) { return result; }
        let (start,size)=self.interval(left); let (next,other)=self.interval(right);
        assert_eq!(start+size,next);
        let result=((self.meta.len() as u64)<<1)|1;
        self.starts.push(start);
        self.meta.push(Meta { left,right,size:size+other,stage:stage as u16,row:u16::MAX,ordinal:(self.calls.len()-begin) as u8 });
        self.known.insert((left,right),result); self.calls.push(Call { left,right,result }); result
    }
    fn replace(&mut self,program:&Program,pc:u16,inputs:&[u64],stage:usize,begin:usize) -> u64 {
        let code=program.code[pc as usize];
        if code.is_input() { return inputs[code.last as usize]; }
        let a=self.replace(program,code.left,inputs,stage,begin);
        let b=self.replace(program,code.right,inputs,stage,begin);
        self.join(a,b,stage,begin)
    }
}
impl Template {
    pub fn state(&self,stage:usize) -> RangeState {
        let h=self.height as usize;
        if stage<=h { RangeState { start:0,height:self.height,last:(h-stage) as u32,repeated:false } }
        else { RangeState { start:0,height:self.height,last:(stage-h) as u32,repeated:true } }
    }
    fn new(height:u32,program:&Program,thresholds:&Thresholds) -> Self {
        let mut b=Builder { meta:Vec::new(),starts:Vec::new(),calls:Vec::new(),known:HashMap::new(),available:HashSet::new() };
        let mut result=Self { height,meta:Vec::new(),stages:Vec::new(),calls:Vec::new(),max_calls:0,values:Vec::new() };
        for stage in 0..=(2*height) as usize {
            let state=result.state(stage); let mut inputs=Vec::new(); let mut start=0u64;
            for h in (state.last..=height).rev() {
                inputs.push(physical_symbol(h,start>>h)); start+=1u64<<h;
            }
            if state.repeated { inputs.push(physical_symbol(state.last,start>>state.last)); }
            b.available.extend(inputs.iter().copied());
            let begin=b.calls.len(); let pc=program.steps[inputs.len()].root;
            let root=b.replace(program,pc,&inputs,stage,begin);
            let end=b.calls.len(); result.max_calls=result.max_calls.max(end-begin);
            result.stages.push(Stage { begin:begin as u16,end:end as u16,root });
        }
        assert!(b.calls.len()<u16::MAX as usize && b.meta.len()<u16::MAX as usize);
        assert!(result.max_calls<=program.max_joins);
        result.meta=b.meta; result.calls=b.calls;
        for stage in 0..result.stages.len() {
            let root=result.stages[stage].root;
            if root&1==0 { continue; }
            let slot=(root>>1) as usize;
            let row=if result.meta[slot].row==u16::MAX {
                let row=result.values.len()/128;
                result.values.resize(result.values.len()+128,NONE);
                result.meta[slot].row=row as u16; row
            } else { result.meta[slot].row as usize };
            let state=result.state(stage);
            for q in 0..128 {
                let time=thresholds.activation(state,q); let at=row*128+q;
                result.values[at]=result.values[at].min(time);
            }
        }
        result
    }
    pub fn first_value(&self,state:RangeState,q:usize,thresholds:&Thresholds) -> u64 {
        let root=self.stages[state.stage()].root;
        if root&1!=0 {
            let row=self.meta[(root>>1) as usize].row as usize;
            let time=self.values[row*128+q]; return if time==NONE { NONE } else { state.start+time };
        }
        let (height,index)=coordinate(root); let start=state.start+(index<<height);
        if height==0 { return if q==0 { start+1 } else { NONE }; }
        let end=start+(1u64<<height);
        if height==1 { return if q==0 { end } else { NONE }; }
        let exponent=height-2; let lower=1u64<<exponent; let global=start>>height;
        debug_assert_eq!(global&1,0);
        let upper=(if global%4==0 { 3u64 } else { 2u64 })<<exponent;
        let mut first=thresholds.first[q];
        if first<lower {
            let suffix=thresholds.minimum(exponent as usize,0,1,q); assert_ne!(suffix,NONE);
            first=lower+suffix;
        }
        if first<upper { end-1+first } else { NONE }
    }
    pub fn reference(&self,anchor:u64,slot:usize,stride:usize) -> u64 {
        let m=self.meta[slot]; let state=self.state(m.stage as usize);
        let event=u64::from(!state.repeated && state.last==0);
        let born=(anchor<<(self.height+2))+state.first();
        born.checked_mul((2*stride) as u64).and_then(|n|n.checked_add(event*stride as u64+m.ordinal as u64)).expect("inner reference capacity")
    }
    pub fn heap_bytes(&self) -> usize {
        self.meta.capacity()*size_of::<Meta>()+self.stages.capacity()*size_of::<Stage>()
            +self.calls.capacity()*size_of::<Call>()+self.values.capacity()*size_of::<u64>()
    }
}

pub struct Blueprint {
    pub(crate) outer:Program,pub(crate) templates:Vec<Template>,pub(crate) inner_stride:usize,
    pub(crate) thresholds:Thresholds,pub(crate) select:Select,pub(crate) mode:Mode,
}
impl Blueprint {
    pub fn new(mode:Mode,height_limit:u32,select:Select) -> Self {
        assert!(height_limit<=60);
        let outer=Program::new(mode); let inner=Program::new(if mode==Mode::Buffered { Mode::Nested } else { mode });
        let thresholds=Thresholds::new();
        let templates:Vec<_>=(0..=height_limit).map(|h|Template::new(h,&inner,&thresholds)).collect();
        let inner_stride=templates.iter().map(|t|t.max_calls).max().unwrap_or(0).max(1);
        Self { outer,templates,inner_stride,thresholds,select,mode }
    }
    pub fn outer_stride(&self) -> usize { 3*self.outer.max_joins }
    pub fn locate(&self,n:u64,pc:u16) -> u64 {
        self.locate_checked(n,pc).expect("outer reference capacity")
    }
    pub fn locate_checked(&self,n:u64,pc:u16) -> Option<u64> {
        let code=self.outer.code[pc as usize]; assert!(!code.is_input());
        let state=range_at(n,code.last as usize,self.select);
        let born=self.templates[state.height as usize].first_value(state,(code.activation-code.last-1) as usize,&self.thresholds);
        assert!(born!=NONE && born<=n);
        let begin=first_changed(born); let relative=code.activation as usize-1-begin;
        assert!(relative<3);
        born.checked_mul(self.outer_stride() as u64).and_then(|base|base.checked_add((relative*self.outer.max_joins+code.ordinal as usize) as u64))
    }
    pub fn decode(&self,reference:u64) -> (u64,u16) {
        let born=reference/self.outer_stride() as u64; let slot=(reference%self.outer_stride() as u64) as usize;
        let count=first_changed(born)+slot/self.outer.max_joins+1; let ordinal=slot%self.outer.max_joins;
        assert!(count<=range_mask(born).count_ones() as usize);
        let pc=self.outer.steps[count-1].end as usize+1+ordinal;
        assert!(pc<self.outer.steps[count].end as usize);
        debug_assert_eq!(self.locate(born,pc as u16),reference); (born,pc as u16)
    }
    pub fn allocated_bytes(&self) -> usize {
        size_of::<Self>()+self.outer.heap_bytes()+self.thresholds.heap_bytes()
            +self.templates.capacity()*size_of::<Template>()+self.templates.iter().map(Template::heap_bytes).sum::<usize>()
    }
}
