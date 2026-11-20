use crate::{index::{hash,Hash},raw_join,source,POLICY};
use ct_semantic_step::balance::checkpoint;

#[allow(dead_code)]
mod square {include!("../../step/src/merkle_square.rs");}

fn append(peaks:&mut Vec<(u64,Hash)>,mut width:u64,mut value:Hash) {
    while peaks.last().is_some_and(|v|v.0==width) {
        value=raw_join(peaks.pop().unwrap().1,value);
        width=width.checked_mul(2).unwrap();
    }
    assert!(peaks.last().is_none_or(|v|v.0>width));
    peaks.push((width,value));
}

fn fold(peaks:&[(u64,Hash)])->Hash {
    peaks.iter().rev().map(|v|v.1).reduce(|right,left|raw_join(left,right)).unwrap_or_else(||hash(&[]))
}

pub struct Log {
    mode:Option<u8>,
    raw:Vec<(u64,Hash)>,
    root:Hash,
    square:square::Online,
    offsets:Vec<(u64,Hash)>,
}

impl Log {
    pub fn new()->Self {
        Self {mode:None,raw:Vec::new(),root:[0;32],square:square::Online::new(square::Algorithm::Sha),offsets:Vec::new()}
    }

    pub fn apply(&mut self,mode:u8,base:u64,count:u64,forest:&[Hash],rows:&[(Hash,source::History)],delta:&mut &[u8]) {
        assert!((4..=9).contains(&mode));
        if let Some(previous)=self.mode {assert_eq!(previous,mode);}
        else {
            self.mode=Some(mode);
            let domain=if mode==8 {&b"NPROUTE0"[..]} else {checkpoint::empty_domain(mode)};
            self.root=hash(domain);
        }
        let widths=source::widths(base,count);
        assert_eq!(widths.len(),forest.len());
        for (width,&h) in widths.into_iter().zip(forest) {append(&mut self.raw,width,h);}
        if mode==8 {
            assert!(delta.is_empty());
            let first=self.square.len();
            let mut value=Vec::with_capacity(57);
            for (key,r) in rows {
                value.clear();
                r.compact(&mut value);
                self.square.append(key,&value);
            }
            let mut entry=[0;25];
            entry[1..9].copy_from_slice(&base.to_be_bytes());
            entry[9..17].copy_from_slice(&base.checked_add(count).unwrap().to_be_bytes());
            entry[17..21].copy_from_slice(&first.to_be_bytes());
            entry[21..].copy_from_slice(&self.square.len().to_be_bytes());
            append(&mut self.offsets,1,hash(&entry));
        } else {
            let actual:Vec<_>=rows.iter().map(|(key,h)|(*key,checkpoint::History{first:h.first,last:h.last,count:h.count,root:h.root})).collect();
            self.root=checkpoint::directory(delta,mode,self.root,&actual);
        }
    }

    pub fn journal(&self,size:u64,epoch:u32)->Vec<u8> {
        let mode=self.mode.unwrap();
        let mut result=if mode==8 {b"MSQLIVE1".to_vec()} else {b"CPLIVE01".to_vec()};
        result.extend_from_slice(&POLICY);
        result.push(if mode==8 {2} else {mode});
        result.extend_from_slice(&size.to_be_bytes());
        result.extend_from_slice(&fold(&self.raw));
        if mode==8 {
            result.extend_from_slice(&epoch.to_be_bytes());
            result.extend_from_slice(&fold(&self.offsets));
            result.extend_from_slice(&self.square.len().to_be_bytes());
            for root in self.square.peak_hashes() {result.extend_from_slice(root);}
        } else {
            result.extend_from_slice(&self.root);
            result.extend_from_slice(&epoch.to_be_bytes());
        }
        result
    }
}
