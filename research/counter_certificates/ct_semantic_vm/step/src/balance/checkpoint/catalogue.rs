use super::{raw_join,source_widths,Row};
use crate::index::{hash,Frontier,Hash};

#[derive(Clone,Copy)]
struct Node {count:u64,digest:Hash}

fn join(left:Node,right:Node)->Node {
    let mut data=[0;88];
    data[..8].copy_from_slice(b"CVNODE01");
    data[8..16].copy_from_slice(&left.count.to_be_bytes());
    data[16..48].copy_from_slice(&left.digest);
    data[48..56].copy_from_slice(&right.count.to_be_bytes());
    data[56..].copy_from_slice(&right.digest);
    Node{count:left.count.checked_add(right.count).unwrap(),digest:hash(&data)}
}

pub(super) struct RawPeaks {raw:Vec<(u64,Hash,Hash)>,empty:Hash}

impl RawPeaks {
    pub(super) fn new()->Self {Self{raw:vec![],empty:hash(b"CVPEAKS0")}}
    pub(super) fn root(&self)->Hash {self.raw.last().map_or(self.empty,|v|v.2)}
    pub(super) fn append(&mut self,base:u64,count:u64,forest:&[Hash]) {
        let widths=source_widths(base,count);
        assert_eq!(widths.len(),forest.len());
        for (mut w,&h) in widths.into_iter().zip(forest) {
            let mut h=h;
            while self.raw.last().is_some_and(|v|v.0==w) {
                h=raw_join(self.raw.pop().unwrap().1,h);
                w=w.checked_mul(2).unwrap();
            }
            assert!(self.raw.last().is_none_or(|v|v.0>w));
            let mut data=[0;80];
            data[..8].copy_from_slice(b"CVPEAKS1");
            data[8..40].copy_from_slice(&self.raw.last().map_or(self.empty,|v|v.2));
            data[40..48].copy_from_slice(&w.to_be_bytes());
            data[48..].copy_from_slice(&h);
            self.raw.push((w,h,hash(&data)));
        }
    }
}

pub(super) fn map_leaf(k:Hash,r:super::History,scratch:&mut Vec<u8>)->Hash {
    scratch.clear();
    scratch.extend_from_slice(b"CVHEAD01");
    r.compact(scratch);
    let mut leaf=[0;73];
    leaf[1..9].copy_from_slice(b"CVKEY001");
    leaf[9..41].copy_from_slice(&k);
    leaf[41..].copy_from_slice(&hash(scratch));
    hash(&leaf)
}

pub struct Catalogue {raw:RawPeaks,blocks:Vec<(Node,Node)>}

impl Catalogue {
    pub fn new()->Self {Self{raw:RawPeaks::new(),blocks:vec![]}}

    pub fn append(&mut self,epoch:u32,base:u64,count:u64,forest:&[Hash],rows:&[Row],chain:Hash) {
        self.raw.append(base,count,forest);
        let mut sorted:Vec<_>=rows.iter().collect();
        sorted.sort_unstable_by_key(|r|r.0);
        assert!(sorted.windows(2).all(|w|w[0].0<w[1].0));
        let mut tree=Frontier::default();
        let mut val=Vec::with_capacity(65);
        for &(k,r) in sorted {tree.append(map_leaf(k,r,&mut val));}
        let mut data=[0;97];
        data[1..9].copy_from_slice(b"CVBLOCK1");
        data[9..13].copy_from_slice(&epoch.to_be_bytes());
        data[13..21].copy_from_slice(&base.to_be_bytes());
        data[21..29].copy_from_slice(&count.to_be_bytes());
        data[29..33].copy_from_slice(&u32::try_from(rows.len()).unwrap().to_be_bytes());
        data[33..65].copy_from_slice(&chain);
        data[65..].copy_from_slice(&tree.root());
        let mut chunk=Node{count:1,digest:hash(&data)};
        let n=self.blocks.len();
        if n>=2 && self.blocks[n-1].0.count==self.blocks[n-2].0.count {
            let b=self.blocks.pop().unwrap().0;
            let a=self.blocks.pop().unwrap().0;
            chunk=join(join(a,b),chunk);
        }
        let head=self.blocks.last().map_or(chunk,|v|join(v.1,chunk));
        assert_eq!(head.count,u64::from(epoch));
        self.blocks.push((chunk,head));
    }

    pub fn journal(&self,policy:Hash,size:u64,epoch:u32)->Vec<u8> {
        let mut out=b"CPCAT001".to_vec();
        out.extend_from_slice(&policy);
        out.push(11);
        out.extend_from_slice(&size.to_be_bytes());
        out.extend_from_slice(&self.raw.root());
        out.extend_from_slice(&self.blocks.last().unwrap().1.digest);
        out.extend_from_slice(&epoch.to_be_bytes());
        out
    }
}
