use crate::CAPACITY;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Select { Portable, Hardware }
impl Select {
    pub fn available() -> Self {
        #[cfg(target_arch="x86_64")]
        if std::is_x86_feature_detected!("bmi2") { return Self::Hardware; }
        Self::Portable
    }
    #[inline]
    pub fn height(self,mut mask:u64,mut rank:u32) -> u32 {
        assert!(rank<mask.count_ones());
        if self==Self::Hardware {
            #[cfg(target_arch="x86_64")]
            { assert!(std::is_x86_feature_detected!("bmi2")); return unsafe { hardware_select(mask,rank) }; }
            #[cfg(not(target_arch="x86_64"))]
            panic!("BMI2 is unavailable on this target");
        }
        let mut low=0; let mut high=64-mask.leading_zeros();
        while high-low>1 {
            let middle=(high+low)/2; let count=(mask>>middle).count_ones();
            if rank<count { low=middle; }
            else { rank-=count; mask &= (1u64<<middle)-1; high=middle; }
        }
        assert!(rank==0 && mask>>low&1==1); low
    }
}
#[cfg(target_arch="x86_64")]
#[target_feature(enable="bmi2")]
unsafe fn hardware_select(mask:u64,rank:u32) -> u32 {
    let bit=1u64<<(mask.count_ones()-rank-1);
    std::arch::x86_64::_pdep_u64(bit,mask).trailing_zeros()
}

#[inline]
pub fn range_mask(n:u64) -> u64 {
    assert!(n<=CAPACITY); let x=n+1;
    ((x>>1)&!x)|(x&(x<<1)&!(x>>1))
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct RangeState { pub start:u64,pub height:u32,pub last:u32,pub repeated:bool }
impl RangeState {
    pub fn stage(self) -> usize { if self.repeated { (self.height+self.last) as usize } else { (self.height-self.last) as usize } }
    pub fn end(self) -> u64 { self.start+(1u64<<(self.height+1))-if self.repeated { 0 } else { 1u64<<self.last } }
    pub fn first(self) -> u64 {
        self.end()+if self.last==0 { 0 } else { (1u64<<(self.last-1))-1 }
    }
    pub fn exponent(self) -> u32 { if self.repeated { self.last-1 } else { self.last.saturating_sub(2) } }
}
#[inline]
pub fn at_height(n:u64,height:u32) -> RangeState {
    assert!(height<=60 && range_mask(n)>>height&1!=0);
    let x=n+1; let start=(x>>(height+2))<<(height+2); let end=start+(1u64<<(height+1));
    if n<end {
        let distance=end-n;
        let last=if distance==1 { 0 } else { 1+64-(distance-2).leading_zeros() };
        RangeState { start,height,last,repeated:false }
    } else { RangeState { start,height,last:64-(n-end+1).leading_zeros(),repeated:true } }
}
#[inline]
pub fn range_at(n:u64,position:usize,select:Select) -> RangeState { at_height(n,select.height(range_mask(n),position as u32)) }
#[inline]
pub fn events(n:u64) -> [Option<RangeState>;2] {
    assert!(n>0 && n<=CAPACITY);
    let x=n+1; let bit=x&x.wrapping_neg(); let s=bit.trailing_zeros();
    let source=if x==bit { None } else {
        let repeated=x&(bit<<1)==0; let end=if repeated { x-bit } else { x+bit };
        let height=end.trailing_zeros()-1;
        Some(RangeState { start:end-(1u64<<(height+1)),height,last:s+1,repeated })
    };
    let leaf=if n&1!=0 { Some(RangeState { start:x-bit,height:s-1,last:0,repeated:false }) } else { None };
    [source,leaf]
}
#[inline]
pub fn first_changed(n:u64) -> usize {
    let e=events(n); let h=e[0].or(e[1]).unwrap().height;
    (range_mask(n)>>(h+1)).count_ones() as usize
}

pub(crate) const NONE:u64=u64::MAX;
const NEEDS:usize=128;
pub(crate) struct Thresholds { suffix:Vec<u64>,pub first:[u64;NEEDS] }
impl Thresholds {
    fn index(bits:usize,a:usize,b:usize,q:usize) -> usize { ((bits*4+(2*a+b))*NEEDS)+q }
    fn score(a:usize,b:usize,c:usize) -> usize { usize::from(a==1 && b==0 || a==0 && b==1 && c==1) }
    pub fn new() -> Self {
        let mut table=Self { suffix:vec![NONE;64*4*NEEDS],first:[NONE;NEEDS] };
        for bits in 0..64 { for a in 0..2 { for b in 0..2 { for q in 0..NEEDS {
            let value=if q==0 { 0 } else if bits==0 {
                if Self::score(a,b,0)>=q { 0 } else { NONE }
            } else {
                let mut value=NONE;
                for c in 0..2 {
                    let rest=table.minimum(bits-1,b,c,q.saturating_sub(Self::score(a,b,c)));
                    if rest!=NONE { value=((c as u64)<<(bits-1))+rest; break; }
                }
                value
            };
            table.suffix[Self::index(bits,a,b,q)]=value;
        } } } }
        table.first[0]=0;
        for q in 1..NEEDS { for bits in 0..64 {
            let suffix=table.minimum(bits,0,1,q);
            if suffix!=NONE { table.first[q]=(1u64<<bits)+suffix; break; }
        } }
        table
    }
    pub fn minimum(&self,bits:usize,a:usize,b:usize,q:usize) -> u64 {
        if q>=NEEDS { NONE } else { self.suffix[Self::index(bits,a,b,q)] }
    }
    pub fn activation(&self,state:RangeState,required:usize) -> u64 {
        let exponent=state.exponent();
        let offset=if state.repeated { self.minimum(exponent as usize,0,1,required) }
        else if state.last>=2 { self.first[required.saturating_sub(1)] }
        else if required==0 { 0 } else { NONE };
        if offset<(1u64<<exponent) { state.first()+offset } else { NONE }
    }
    pub fn heap_bytes(&self) -> usize { self.suffix.capacity()*size_of::<u64>() }
}
