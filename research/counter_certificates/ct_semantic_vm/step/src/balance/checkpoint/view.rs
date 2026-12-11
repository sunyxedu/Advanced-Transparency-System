use super::{apply,empty_domain,history::read_compact,raw_join,refined_packets,source_statement,source_widths,Row};
use crate::{index::{hash,Hash},read};

#[allow(dead_code)]
mod square {include!("../../merkle_square.rs");}
mod carry {include!("../../../../checkpoint_carry.rs");}

fn append(peaks:&mut Vec<(u64,Hash)>,mut width:u64,mut value:Hash) {
    while peaks.last().is_some_and(|v|v.0==width) {
        value=raw_join(peaks.pop().unwrap().1,value);
        width=width.checked_mul(2).unwrap();
    }
    assert!(peaks.last().is_none_or(|v|v.0>width));
    peaks.push((width,value));
}

pub struct Log {
    mode:Option<u8>,
    raw:Vec<(u64,Hash)>,
    root:Hash,
    square:Option<square::Online>,
    offsets:Vec<(u64,Hash)>,
    boundaries:u32,
}

impl Log {
    pub fn new()->Self {
        Self{mode:None,raw:Vec::new(),root:[0;32],square:None,offsets:Vec::new(),boundaries:0}
    }

    pub fn apply(&mut self,mode:u8,base:u64,count:u64,forest:&[Hash],rows:&[Row],delta:&mut &[u8],stride:Option<u32>) {
        assert!((4..=10).contains(&mode));
        if let Some(old)=self.mode {assert_eq!(old,mode);}
        else {
            self.mode=Some(mode);
            if mode==8 || mode==10 {
                let algorithm=if mode==8 {square::Algorithm::Sha} else {square::Algorithm::Shake};
                self.square=Some(square::Online::new(algorithm));
            } else {self.root=hash(empty_domain(mode));}
        }
        let widths=source_widths(base,count);
        assert_eq!(widths.len(),forest.len());
        for (width,&h) in widths.into_iter().zip(forest) {append(&mut self.raw,width,h);}
        let end=base.checked_add(count).unwrap();
        if let Some(s)=stride {
            let packets=refined_packets(delta,base,count,s,rows);
            let mut at=base;
            for packet in packets {
                let stop=at+(end-at).min(u64::from(s));
                self.packet(delta,mode,at,stop,&packet);
                at=stop;
            }
            assert_eq!(at,end);
        } else {self.packet(delta,mode,base,end,rows);}
        assert!(delta.is_empty());
    }

    fn packet(&mut self,delta:&mut &[u8],mode:u8,base:u64,end:u64,rows:&[Row]) {
        if let Some(square)=&mut self.square {
            let first=square.len();
            let mut value=Vec::with_capacity(57);
            for (key,r) in rows {
                value.clear();
                r.compact(&mut value);
                square.append(key,&value);
            }
            let mut entry=[0;25];
            entry[1..9].copy_from_slice(&base.to_be_bytes());
            entry[9..17].copy_from_slice(&end.to_be_bytes());
            entry[17..21].copy_from_slice(&first.to_be_bytes());
            entry[21..].copy_from_slice(&square.len().to_be_bytes());
            append(&mut self.offsets,1,hash(&entry));
            self.boundaries=self.boundaries.checked_add(1).unwrap();
        } else if !rows.is_empty() {
            self.root=apply(delta,mode,self.root,rows);
        }
    }

    pub fn journal(&self,policy:Hash,size:u64,epoch:u32)->Vec<u8> {
        let mode=self.mode.unwrap();
        let mut result=if self.square.is_some() {b"MSQLIVE1".to_vec()} else {b"CPLIVE01".to_vec()};
        result.extend_from_slice(&policy);
        result.push(match mode {8=>2,10=>1,_=>mode});
        result.extend_from_slice(&size.to_be_bytes());
        result.extend_from_slice(&super::fold(&self.raw));
        if let Some(square)=&self.square {
            result.extend_from_slice(&self.boundaries.to_be_bytes());
            result.extend_from_slice(&super::fold(&self.offsets));
            result.extend_from_slice(&square.len().to_be_bytes());
            for h in square.peak_hashes() {result.extend_from_slice(h);}
        } else {
            result.extend_from_slice(&self.root);
            result.extend_from_slice(&epoch.to_be_bytes());
        }
        result
    }
}

pub struct Stream {
    policy:Option<Hash>,
    size:u64,
    pub epochs:u32,
    chain:Hash,
    log:Log,
    catalogue:Option<super::catalogue::Catalogue>,
    snapshot:Option<super::snapshot::Snapshot>,
}

impl Stream {
    pub fn new()->Self {
        Self{policy:None,size:0,epochs:0,chain:hash(b"CPCHAIN0"),log:Log::new(),catalogue:None,snapshot:None}
    }

    pub fn advance(&mut self,mut frame:&[u8]) {
        assert_eq!(&read::<8>(&mut frame),b"CPVWFR01");
        let policy=read(&mut frame);
        if let Some(old)=self.policy {assert_eq!(old,policy);} else {self.policy=Some(policy);}
        let mode=read::<1>(&mut frame)[0];
        let base=u64::from_be_bytes(read(&mut frame));
        let n=u64::from_be_bytes(read(&mut frame));
        let k=u32::from_be_bytes(read(&mut frame)) as usize;
        assert_eq!(base,self.size);
        assert!((1..=1<<20).contains(&n) && k<=1<<24);
        let forest:Vec<Hash>=source_widths(base,n).into_iter().map(|_|read(&mut frame)).collect();
        assert!(k<=frame.len()/73);
        let rows:Vec<Row>=(0..k).map(|_|(read(&mut frame),read_compact(&mut frame))).collect();
        let public=source_statement(policy,base,n,&forest,&rows);
        let stride=u32::from_be_bytes(read(&mut frame));
        self.chain=carry::add(self.chain,public.as_slice().try_into().unwrap(),hash);
        if mode==12 {
            assert!(self.log.mode.is_none() && self.catalogue.is_none());
            self.snapshot.get_or_insert_with(super::snapshot::Snapshot::new)
                .advance(&mut frame,base,n,&forest,&rows,stride);
        } else if mode==11 {
            assert!(self.snapshot.is_none() && self.log.mode.is_none() && stride==0 && frame.is_empty());
            self.catalogue.get_or_insert_with(super::catalogue::Catalogue::new)
                .append(self.epochs.checked_add(1).unwrap(),base,n,&forest,&rows,self.chain);
        } else {
            assert!(self.catalogue.is_none() && self.snapshot.is_none());
            self.log.apply(mode,base,n,&forest,&rows,&mut frame,(stride!=0).then_some(stride));
        }
        self.size=base.checked_add(n).unwrap();
        self.epochs=self.epochs.checked_add(1).unwrap();
    }

    pub fn certificate(&self)->Vec<u8> {
        let policy=self.policy.unwrap();
        let mut out=b"CPVIEW01".to_vec();
        out.extend_from_slice(&carry::journal(policy,self.size,self.epochs,self.chain));
        let inner=match (&self.catalogue,&self.snapshot) {
            (Some(c),None)=>c.journal(policy,self.size,self.epochs),
            (None,Some(s))=>s.journal(policy,self.size,self.epochs),
            (None,None)=>self.log.journal(policy,self.size,self.epochs),
            _=>unreachable!(),
        };
        out.extend_from_slice(&inner);
        out
    }
}
