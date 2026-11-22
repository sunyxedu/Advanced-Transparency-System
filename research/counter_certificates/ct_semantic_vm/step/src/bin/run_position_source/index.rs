use crate::native::History;
use crate::wire::h;
pub use crate::wire::{hash,Hash};

#[derive(Clone, Copy)]
struct Cell {
    rank: u8,
    chunk: History,
    aggregate: History,
    previous: Option<usize>,
    digest: Hash,
}

#[derive(Default)]
pub struct Runs {
    tail: Option<History>,
    closed: Option<usize>,
    cells: Vec<Cell>,
}

fn interval(a: u64, b: u64, domain: Hash) -> History {
    assert!(a<=b && b<u64::MAX);
    History{first:a,last:b,count:b-a+1,root:domain}
}

impl Runs {
    pub fn add(&mut self, a:u64,b:u64,leaf:Hash,empty:Hash) {
        let Some(old) = self.tail else {
            self.tail=Some(interval(a,b,leaf));
            return;
        };
        assert!(old.last<a);
        if old.last+1==a {
            self.tail=Some(interval(old.first,b,leaf));
            return;
        }
        let (mut chunk,mut rank,mut prev)=(old,0,self.closed);
        if let Some(x)=prev {
            let recent=self.cells[x];
            if let Some(y)=recent.previous {
                let older=self.cells[y];
                if older.rank==recent.rank {
                    chunk=History::join(History::join(older.chunk,recent.chunk),old);
                    rank=recent.rank.checked_add(1).unwrap();
                    prev=older.previous;
                }
            }
        }
        let aggregate=prev.map_or(chunk,|j|History::join(self.cells[j].aggregate,chunk));
        let back=prev.map_or(empty,|j|self.cells[j].digest);
        let mut body=vec![rank];
        chunk.full(&mut body);aggregate.full(&mut body);body.extend(back);
        self.closed=Some(self.cells.len());
        self.cells.push(Cell{rank,chunk,aggregate,previous:prev,digest:h(b"RCcell01",&[&body])});
        self.tail=Some(interval(a,b,leaf));
    }

    pub fn head(&self,key:Hash,empty:Hash)->Hash {
        let tail=self.tail.unwrap();
        let top=self.closed.map(|i|self.cells[i]);
        let root=top.map_or(tail,|c|History::join(c.aggregate,tail));
        let side=h(b"RClive01",&[&tail.first.to_be_bytes(),&top.map_or(empty,|c|c.digest)]);
        let mut desc=Vec::with_capacity(56);root.full(&mut desc);
        let posting=h(b"RChead01",&[&desc,&side]);
        h(b"BMLEAF01",&[&key,&(root.last+1).to_be_bytes(),&root.count.to_be_bytes(),&posting])
    }
}

pub enum Tree {
    Leaf(Hash,Hash),
    Fork{representative:Hash,bit:u8,digest:Hash,left:Box<Tree>,right:Box<Tree>},
}

impl Tree {
    pub fn digest(&self)->Hash {
        match self {Self::Leaf(_,h)=>*h,Self::Fork{digest,..}=>*digest}
    }
    fn key(&self)->Hash {
        match self {Self::Leaf(k,_)=>*k,Self::Fork{representative,..}=>*representative}
    }
}

fn differing(a:Hash,b:Hash)->u16 {
    for (j,(x,y)) in a.into_iter().zip(b).enumerate() {
        if x!=y{return j as u16*8+(x^y).leading_zeros() as u16;}
    }
    256
}

fn bit(key:&Hash,d:u8)->bool {key[usize::from(d)/8]&(128>>(d%8))!=0}

pub fn merge(old:Option<Box<Tree>>, updates:&[(Hash,Hash)])->Option<Box<Tree>>{
    if updates.is_empty(){return old;}
    let first=updates.first().unwrap().0;
    let last=updates.last().unwrap().0;
    let rep=old.as_ref().map_or(first,|t|t.key());
    let d=differing(first.min(rep),last.max(rep)).min(match old.as_deref(){
        Some(Tree::Fork{bit,..})=>u16::from(*bit),_=>256,
    });
    if d==256 {
        assert_eq!(updates.len(),1);
        return Some(Box::new(Tree::Leaf(first,updates[0].1)));
    }
    let d=d as u8;
    let mid=updates.partition_point(|(k,_)|!bit(k,d));
    let (a,b)=match old.map(|t|*t){
        Some(Tree::Fork{bit,left,right,..}) if bit==d=>(Some(left),Some(right)),
        Some(t) if bit(&rep,d)=>(None,Some(Box::new(t))),
        Some(t)=>(Some(Box::new(t)),None),
        None=>(None,None),
    };
    let left=merge(a,&updates[..mid]).unwrap();
    let right=merge(b,&updates[mid..]).unwrap();
    let digest=h(b"BMFORK01",&[&[d],&left.digest(),&right.digest()]);
    Some(Box::new(Tree::Fork{representative:left.key(),bit:d,digest,left,right}))
}
