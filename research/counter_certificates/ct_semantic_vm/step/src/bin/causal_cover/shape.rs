//! Bind an ordered tree's shape at the same BEedit01 fragment boundaries as its native data root.
use crate::{edit::Node,wire::{h,hash,Hash,Input}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub count:u64,
    pub height:u64,
    pub left:u64,
    pub right:u64,
    pub window:u64,
    pub seal:Hash,
}

impl Shape {
    pub fn empty()->Self {Self{count:0,height:0,left:0,right:0,window:0,seal:hash(b"SHempty1")}}
    pub fn leaf()->Self {Self{count:1,height:0,left:0,right:0,window:0,seal:hash(b"SHentry1")}}

    fn bytes(self)->[u8;72] {
        let mut out=[0u8;72];
        for (i,n) in [self.count,self.height,self.left,self.right,self.window].into_iter().enumerate() {
            out[8*i..8*i+8].copy_from_slice(&n.to_be_bytes());
        }
        out[40..].copy_from_slice(&self.seal);out
    }

    pub fn encode(self,out:&mut Vec<u8>) {out.extend_from_slice(&self.bytes());}

    pub fn parse(r:&mut Input)->Self {
        let v=Self{count:r.u64(),height:r.u64(),left:r.u64(),right:r.u64(),window:r.u64(),seal:r.hash()};
        v.check();v
    }

    fn check(self) {
        match self.count {
            0=>assert_eq!(self,Self::empty()),
            1=>assert_eq!(self,Self::leaf()),
            _=>{
                assert!(self.height<self.count && self.left>0 && self.right>0 && self.left<=self.height && self.right<=self.height);
                assert!(self.height<=self.window && self.window<=self.left.saturating_add(self.right));
            }
        }
    }

    pub fn join(a:Self,b:Self)->Self {
        assert!(a.count>0 && b.count>0);
        Self{count:a.count.checked_add(b.count).unwrap(),height:a.height.max(b.height).checked_add(1).unwrap(),
             left:a.left.checked_add(1).unwrap().max(b.left),right:a.right.max(b.right.checked_add(1).unwrap()),
             window:a.window.max(b.window).checked_add(1).unwrap().max(a.right.checked_add(b.left).unwrap()),
             seal:h(b"SHjoin01",&[&a.bytes(),&b.bytes()])}
    }
}

fn natural(r:&mut Input)->u64 {
    let mut value=0;
    for i in 0..10 {
        let b=r.byte();let digit=u64::from(b&127);
        assert!(i<9 || b<=1);value|=digit<<(7*i);
        if b<128 {assert!(i==0 || digit!=0);return value;}
    }
    panic!("oversized shape coordinate")
}

fn program<'a>(r:&mut Input<'a>,leaves:usize,width:usize)->&'a [u8] {
    let ops=leaves.checked_mul(2).unwrap().saturating_sub(1);
    let bits=ops.checked_mul(width).unwrap();let data=r.take(bits.div_ceil(8));
    if bits%8!=0 {assert_eq!(data[data.len()-1]>>(bits%8),0);}
    data
}

fn evaluate<T:Copy>(code:&[u8],n:usize,width:usize,mut term:impl FnMut(u8)->T,join:impl Fn(T,T)->T)->Option<T> {
    if n==0 {return None;}
    let mut stack=Vec::new();let mut leaves=0;
    for i in 0..n.checked_mul(2).unwrap()-1 {
        let bit=i*width;let tag=(code[bit/8]>>(bit%8))&((1<<width)-1);
        if usize::from(tag)==width {
            let b=stack.pop().unwrap();let a=stack.pop().unwrap();stack.push(join(a,b));
        } else {
            assert!(usize::from(tag)<width && leaves<n);stack.push(term(tag));leaves+=1;
        }
    }
    assert!(stack.len()==1 && leaves==n);stack.pop()
}

/// Verify shape correspondence to the old public summary. The caller independently runs edit::apply on `edit`.
pub fn apply(edit:&[u8],sidecar:&[u8],old:Shape,inserted:usize)->Shape {
    old.check();
    if inserted==0 {assert!(edit.is_empty() && sidecar.is_empty());return old;}
    let mut r=Input(edit);let mut w=Input(sidecar);
    assert_eq!(r.take(8),b"BEedit01");assert_eq!(w.take(8),b"SHside01");
    let count=r.u32() as usize;assert!(count as u64<=old.count && count<=r.0.len()/41);
    let leaf=Shape::leaf();let mut terms=Vec::with_capacity(count);
    for _ in 0..count {
        let s=match r.byte(){
            0=>{let n=r.u64();assert!(n>0);r.take(32);
                if n==1 {leaf} else {let s=Shape{count:n,height:natural(&mut w),left:natural(&mut w),right:natural(&mut w),window:natural(&mut w),seal:w.hash()};s.check();s}}
            1=>{r.take(72);leaf}
            _=>panic!("unknown BEedit01 fragment"),
        };
        terms.push(s);
    }
    w.done();
    let mut past=terms.iter();
    let before=evaluate(program(&mut r,count,1),count,1,|_|*past.next().unwrap(),Shape::join).unwrap_or_else(Shape::empty);
    assert!(before==old && past.next().is_none());
    let size=count.checked_add(inserted).unwrap();let mut past=terms.iter();let mut fresh=0;
    let next=evaluate(program(&mut r,size,2),size,2,|tag|{if tag==0 {*past.next().unwrap()} else {fresh+=1;leaf}},Shape::join).unwrap();
    r.done();assert!(past.next().is_none() && fresh==inserted && next.count==old.count.checked_add(inserted as u64).unwrap());next
}

fn full(code:&[u8],leaves:&[Hash])->(Node,Shape) {
    let term=Shape::leaf();let mut values=leaves.iter();
    let result=evaluate(code,leaves.len(),1,|_|(Node(1,*values.next().unwrap()),term),|(a,sa),(b,sb)|{
        let digest=h(b"ASbranch",&[&a.0.to_be_bytes(),&a.1,&b.0.to_be_bytes(),&b.1]);
        (Node(a.0.checked_add(b.0).unwrap(),digest),Shape::join(sa,sb))
    });
    assert!(values.next().is_none());result.unwrap_or_else(||(Node::empty(),Shape::empty()))
}

/// Rebracket the identical ordered BHentry digest vector and certify both the previous data and shape roots.
pub fn freeze(blob:&[u8],old:Node,old_shape:Shape)->(Node,Shape) {
    old_shape.check();assert_eq!(old_shape.count,old.0);let n=usize::try_from(old.0).unwrap();let mut r=Input(blob);
    assert_eq!(r.take(8),b"SHfix001");let before=program(&mut r,n,1);let after=program(&mut r,n,1);
    assert_eq!(r.0.len(),n.checked_mul(32).unwrap());let leaves:Vec<Hash>=(0..n).map(|_|r.hash()).collect();r.done();
    let (bound,s)=full(before,&leaves);assert!(bound==old && s==old_shape);full(after,&leaves)
}
