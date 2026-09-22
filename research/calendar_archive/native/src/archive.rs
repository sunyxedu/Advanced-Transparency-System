use crate::{Blueprint,CAPACITY,Mode,RankBits,Result,Select,Summary,Verifier,events,first_changed,range_at,range_mask,require};
use crate::blueprint::{coordinate,physical_symbol};
use std::sync::Arc;

/// Retained record-dependent state is digest arrays and an occupied-slot rank
/// index. Children, sizes and historical root IDs are not stored per node.
pub struct Archive {
    context:[u8;32],
    blueprint:Arc<Blueprint>,
    physical:Vec<Vec<[u8;48]>>,
    inner:Vec<Vec<[u8;48]>>,
    outer:Vec<[u8;48]>,
    rank:RankBits,
    size:u64,
    limit:u64,
    current:Summary,
    hashes:u64,
    max_hashes:u64,
    physical_reuses:u64,
    outer_reuses:u64,
}
impl Archive {
    pub fn new(context:[u8;32],mode:Mode,select:Select) -> Self {
        let blueprint=Arc::new(Blueprint::new(mode,60,select));
        Self::with_blueprint(context,blueprint)
    }
    pub fn with_blueprint(context:[u8;32],blueprint:Arc<Blueprint>) -> Self {
        assert_eq!(blueprint.templates.len(),61,"complete native geometry setup");
        let stride=blueprint.outer_stride().max(2*blueprint.inner_stride).max(2);
        // Reserve two reference type bits and the high bit used by proof frames.
        let limit=CAPACITY.min(isize::MAX as u64/(4*stride) as u64-1);
        let mut rank=RankBits::default(); rank.append(0,blueprint.outer_stride());
        let current=Summary::empty(&context).wrap(&context,2,0,blueprint.mode).unwrap();
        Self { context,blueprint,physical:vec![Vec::new();62],inner:vec![Vec::new();61],outer:Vec::new(),rank,
            size:0,limit,current,hashes:0,max_hashes:0,physical_reuses:0,outer_reuses:0 }
    }
    pub fn with_limit(context:[u8;32],mode:Mode,select:Select,limit:u64) -> Result<Self> {
        let mut archive=Self::new(context,mode,select);
        require(limit>0 && limit<=archive.limit,"requested archive capacity")?;
        archive.limit=limit; Ok(archive)
    }
    pub fn len(&self) -> u64 { self.size }
    pub fn is_empty(&self) -> bool { self.size==0 }
    pub fn storage_capacity(&self) -> u64 { self.limit }
    pub fn root(&self) -> Summary { self.current }
    pub fn verifier(&self) -> Verifier { Verifier::new(self.context,2,0,self.blueprint.mode) }
    pub fn internal_hashes(&self) -> u64 { self.hashes }
    pub fn max_append_hashes(&self) -> u64 { self.max_hashes }
    pub fn reuse_counts(&self) -> [u64;2] { [self.physical_reuses,self.outer_reuses] }
    pub fn node_counts(&self) -> [usize;3] { [self.physical.iter().map(Vec::len).sum(),self.inner.iter().map(Vec::len).sum(),self.outer.len()] }
    pub fn physical_counts(&self) -> Vec<usize> { self.physical.iter().map(Vec::len).collect() }
    pub fn inner_counts(&self) -> Vec<usize> { self.inner.iter().map(Vec::len).collect() }
    pub fn retained_payload_bytes(&self) -> usize { 48*self.node_counts().iter().sum::<usize>()+self.rank.payload_bytes() }
    pub fn rank_payload_bytes(&self) -> usize { self.rank.payload_bytes() }
    pub fn public_allocated_bytes(&self) -> usize { self.blueprint.allocated_bytes()+2*size_of::<usize>() }
    pub fn allocated_bytes(&self) -> usize {
        size_of::<Self>()+self.public_allocated_bytes()+self.rank.heap_bytes()
            +(self.physical.capacity()+self.inner.capacity())*size_of::<Vec<[u8;48]>>()
            +48*(self.physical.iter().map(Vec::capacity).sum::<usize>()+self.inner.iter().map(Vec::capacity).sum::<usize>()+self.outer.capacity())
    }
    #[inline]
    fn physical_reference(height:u32,index:u64) -> usize { (physical_symbol(height,index)<<1) as usize }
    #[inline]
    fn inner_reference(&self,height:u32,anchor:u64,slot:usize) -> usize {
        let value=self.blueprint.templates[height as usize].reference(anchor,slot,self.blueprint.inner_stride);
        value.checked_mul(4).and_then(|v|v.checked_add(1)).and_then(|v|usize::try_from(v).ok()).expect("inner typed reference capacity")
    }
    fn inner_location(&self,reference:usize) -> (usize,u64,usize) {
        let value=(reference>>2) as u64; let stride=self.blueprint.inner_stride as u64;
        let born=value/(2*stride); let offset=value%(2*stride);
        let state=events(born)[(offset/stride) as usize].expect("inner creation event");
        let template=&self.blueprint.templates[state.height as usize];
        let stage=template.stages[state.stage()]; let call=template.calls[stage.begin as usize+(offset%stride) as usize];
        assert!(call.result&1!=0);
        (state.height as usize,state.start>>(state.height+2),(call.result>>1) as usize)
    }
    #[inline]
    fn translated(&self,height:u32,anchor:u64,symbol:u64) -> usize {
        if symbol&1==0 {
            let (h,i)=coordinate(symbol); let start=anchor<<(height+2);
            Self::physical_reference(h,i+(start>>h))
        } else { self.inner_reference(height,anchor,(symbol>>1) as usize) }
    }
    fn range_root(&self,state:crate::RangeState) -> usize {
        let root=self.blueprint.templates[state.height as usize].stages[state.stage()].root;
        self.translated(state.height,state.start>>(state.height+2),root)
    }
    fn outer_operand(&self,n:u64,pc:u16) -> usize {
        let code=self.blueprint.outer.code[pc as usize];
        if code.is_input() { self.range_root(range_at(n,code.last as usize,self.blueprint.select)) }
        else {
            self.blueprint.locate(n,pc).checked_mul(4).and_then(|v|v.checked_add(2)).and_then(|v|usize::try_from(v).ok()).expect("outer typed reference capacity")
        }
    }
    pub(crate) fn root_id(&self,n:u64) -> usize {
        let count=range_mask(n).count_ones() as usize;
        self.outer_operand(n,self.blueprint.outer.steps[count].root)
    }
    #[inline]
    fn digest(&self,id:usize) -> [u8;48] {
        match id&3 {
            0 => { let (h,i)=coordinate((id>>1) as u64); self.physical[h as usize][i as usize] }
            1 => { let (h,a,s)=self.inner_location(id); self.inner[h][a as usize*self.blueprint.templates[h].meta.len()+s] }
            2 => self.outer[self.rank.occupied_rank(id>>2)],
            _ => panic!("reserved reference tag"),
        }
    }
    pub(crate) fn summary(&self,id:usize) -> Summary {
        let size=match id&3 {
            0 => { let (h,_)=coordinate((id>>1) as u64); 1u64<<h }
            1 => { let (h,_,s)=self.inner_location(id); self.blueprint.templates[h].meta[s].size }
            2 => {
                let (born,pc)=self.blueprint.decode((id>>2) as u64); let code=self.blueprint.outer.code[pc as usize];
                let left=range_at(born,code.first as usize,self.blueprint.select);
                let right=range_at(born,code.last as usize,self.blueprint.select); right.end()-left.start
            }
            _ => panic!("reserved reference tag"),
        };
        Summary { size,digest:self.digest(id) }
    }
    pub(crate) fn children(&self,id:usize) -> Option<[usize;2]> {
        match id&3 {
            0 => { let (h,i)=coordinate((id>>1) as u64); if h==0 { None } else { Some([Self::physical_reference(h-1,2*i),Self::physical_reference(h-1,2*i+1)]) } }
            1 => {
                let (h,a,s)=self.inner_location(id); let m=self.blueprint.templates[h].meta[s];
                Some([self.translated(h as u32,a,m.left),self.translated(h as u32,a,m.right)])
            }
            2 => {
                let (born,pc)=self.blueprint.decode((id>>2) as u64); let c=self.blueprint.outer.code[pc as usize];
                Some([self.outer_operand(born,c.left),self.outer_operand(born,c.right)])
            }
            _ => panic!("reserved reference tag"),
        }
    }
    fn materialize_physical(&mut self,h:u32,i:u64) {
        let index=i as usize; assert!(index<=self.physical[h as usize].len());
        if index<self.physical[h as usize].len() { self.physical_reuses+=1; return; }
        let children=[Summary { size:1u64<<(h-1),digest:self.physical[h as usize-1][2*index] },
                      Summary { size:1u64<<(h-1),digest:self.physical[h as usize-1][2*index+1] }];
        let result=Summary::join(&children).expect("bounded physical node");
        self.physical[h as usize].push(result.digest); self.hashes+=1;
    }
    pub fn append(&mut self,record:&[u8]) -> Result<()> {
        let n=self.size.checked_add(1).filter(|&n|n<=self.limit).ok_or("archive reference capacity")?;
        let before=self.hashes;
        self.physical[0].push(Summary::leaf(&self.context,record).digest);
        let x=n+1; let bit=x&x.wrapping_neg();
        if x!=bit {
            let height=bit.trailing_zeros()+1; let delay=(1u64<<(height-1))-1;
            self.materialize_physical(height,(n-delay)/(1u64<<height)-1);
        }
        for state in events(n).into_iter().flatten() {
            let h=state.height as usize; let anchor=state.start>>(state.height+2);
            let stage=self.blueprint.templates[h].stages[state.stage()];
            for at in stage.begin..stage.end {
                let c=self.blueprint.templates[h].calls[at as usize];
                if c.result&1==0 {
                    let id=self.translated(state.height,anchor,c.result); let (level,index)=coordinate((id>>1) as u64);
                    self.materialize_physical(level,index);
                } else {
                    let slot=(c.result>>1) as usize;
                    assert_eq!(self.inner[h].len(),anchor as usize*self.blueprint.templates[h].meta.len()+slot);
                    let children=[self.summary(self.translated(state.height,anchor,c.left)),self.summary(self.translated(state.height,anchor,c.right))];
                    let result=Summary::join(&children).expect("bounded inner node"); self.inner[h].push(result.digest); self.hashes+=1;
                }
            }
        }
        let count=range_mask(n).count_ones() as usize; let changed=first_changed(n); assert!(count-changed<=3);
        let stride=self.blueprint.outer_stride();
        let begin=self.blueprint.outer.steps[changed].end; let end=self.blueprint.outer.steps[count].end;
        for pc in begin..end {
            let code=self.blueprint.outer.code[pc as usize]; if code.is_input() { continue; }
            let virtual_id=self.blueprint.locate(n,pc) as usize;
            if virtual_id<n as usize*stride {
                assert!(self.rank.get(virtual_id)); self.outer_reuses+=1; continue;
            }
            assert!(virtual_id>=self.rank.len() && virtual_id<(n as usize+1)*stride);
            let children=[self.summary(self.outer_operand(n,code.left)),self.summary(self.outer_operand(n,code.right))];
            let result=Summary::join(&children).expect("bounded outer node");
            self.rank.append(0,virtual_id-self.rank.len()); self.rank.append(1,1);
            self.outer.push(result.digest); self.hashes+=1;
        }
        self.rank.append(0,(n as usize+1)*stride-self.rank.len());
        debug_assert_eq!(self.rank.ones(),self.outer.len());
        let id=self.root_id(n);
        self.current=Summary { size:n,digest:self.digest(id) }.wrap(&self.context,2,0,self.blueprint.mode)?;
        self.size=n; let work=self.hashes-before; self.max_hashes=self.max_hashes.max(work);
        assert!(work<=1+2*self.blueprint.inner_stride as u64+stride as u64); Ok(())
    }
    pub fn checkpoint(&self,n:u64) -> Result<Summary> {
        require(n<=self.size,"historical endpoint")?;
        if n==self.size { return Ok(self.current); }
        let raw=if n==0 { Summary::empty(&self.context) } else { Summary { size:n,digest:self.digest(self.root_id(n)) } };
        raw.wrap(&self.context,2,0,self.blueprint.mode)
    }
}
