use super::{balanced,catalogue::{map_leaf,RawPeaks},core::Group,source_widths,History,Row};
use crate::{index::{hash,Frontier,Hash},read};
use std::io::Read;

struct Slot {
    key:Hash,
    last:Option<u64>,
    tail:Option<History>,
    sealed:Vec<(u64,History,History)>,
    pages:u64,
}

impl Slot {
    fn new(key:Hash)->Self {Self{key,last:None,tail:None,sealed:vec![],pages:0}}

    fn push(&mut self,cap:u32,pos:u64,value:Hash,empty:Hash) {
        assert!(self.last.is_none_or(|p|p<pos));
        self.last=Some(pos);
        let prior=self.tail;
        let mut data=[0;80];
        data[..8].copy_from_slice(b"PVROW001");
        data[8..40].copy_from_slice(&prior.map_or(empty,|r|r.root));
        data[40..48].copy_from_slice(&pos.to_be_bytes());
        data[48..].copy_from_slice(&value);
        let mut next=History{first:prior.map_or(pos,|r|r.first),last:pos,count:prior.map_or(1,|r|r.count+1),root:hash(&data)};
        if next.count<u64::from(cap) {self.tail=Some(next);return;}
        assert_eq!(next.count,u64::from(cap));
        self.tail=None;
        self.pages=self.pages.checked_add(1).unwrap();
        let mut weight=1;
        let n=self.sealed.len();
        if n>=2 && self.sealed[n-1].0==self.sealed[n-2].0 {
            let (_,b,_)=self.sealed.pop().unwrap();
            let (w,a,_)=self.sealed.pop().unwrap();
            next=History::join(History::join(a,b),next);
            weight=2*w+1;
        }
        let prefix=self.sealed.last().map_or(next,|r|History::join(r.2,next));
        self.sealed.push((weight,next,prefix));
    }

    fn head(&self,cap:u32)->History {
        let mut data=b"PVSLOT01".to_vec();
        data.extend_from_slice(&cap.to_be_bytes());
        data.extend_from_slice(&self.pages.to_be_bytes());
        let sealed=self.sealed.last().map(|r|r.2);
        for part in [sealed,self.tail] {
            data.push(u8::from(part.is_some()));
            if let Some(r)=part {r.full(&mut data);}
        }
        History{first:sealed.or(self.tail).unwrap().first,last:self.last.unwrap(),
                count:self.pages.checked_mul(u64::from(cap)).unwrap().checked_add(self.tail.map_or(0,|r|r.count)).unwrap(),root:hash(&data)}
    }
}

struct Occurrences {key:Hash,positions:Vec<usize>}

pub struct Snapshot {
    cap:Option<u32>,
    raw:RawPeaks,
    slots:Vec<Slot>,
    base_end:u64,
    base_keys:usize,
    base_root:Hash,
    pending:u64,
    delta:Hash,
    empty_tail:Hash,
}

impl Snapshot {
    pub fn new()->Self {
        Self{cap:None,raw:RawPeaks::new(),slots:vec![],base_end:0,base_keys:0,base_root:hash(&[]),
             pending:0,delta:hash(b"BALNONE1"),empty_tail:hash(b"PVEMPTY1")}
    }

    pub fn advance(&mut self,input:&mut &[u8],base:u64,n:u64,forest:&[Hash],rows:&[Row],stride:u32) {
        let cap=u32::from_be_bytes(read(input));
        assert!((2..1<<20).contains(&cap));
        assert!(self.cap.is_none_or(|previous|previous==cap));
        self.cap=Some(cap);
        self.raw.append(base,n,forest);
        if rows.is_empty() {assert!(input.is_empty());return;}
        let count=usize::try_from(n).unwrap();
        assert!(count<=input.len()/32);
        let leaves:Vec<Hash>=(0..count).map(|_|read(input)).collect();
        let mut offset=0;
        for (width,h) in source_widths(base,n).into_iter().zip(forest) {
            let mut tree=Frontier::default();
            let end=offset+usize::try_from(width).unwrap();
            for &leaf in &leaves[offset..end] {tree.append(leaf);}
            assert_eq!(tree.root(),*h);
            offset=end;
        }
        let span=if stride==0 {count} else {stride as usize};
        let mut packets:Vec<Vec<Occurrences>>=(0..count.div_ceil(span)).map(|_|vec![]).collect();
        let bytes=(usize::BITS-(count-1).leading_zeros()).div_ceil(8) as usize;
        let mut seen=std::collections::BTreeSet::new();
        for &(key,h) in rows {
            assert!(seen.insert(key));
            let mut group=Group::default();
            let mut prior=None;
            for _ in 0..h.count {
                let mut b=[0;4];
                input.read_exact(&mut b[4-bytes..]).unwrap();
                let i=u32::from_be_bytes(b) as usize;
                assert!(i<count && prior.is_none_or(|p|p<i));
                group.push(History::atom(base+i as u64,leaves[i]));
                let packet=&mut packets[i/span];
                if prior.is_none_or(|p|p/span!=i/span) {
                    packet.push(Occurrences{key,positions:vec![]});
                }
                packet.last_mut().unwrap().positions.push(i);
                prior=Some(i);
            }
            assert_eq!(group.root(),h);
        }
        for (j,packet) in packets.into_iter().enumerate() {
            let mut normalized=Vec::with_capacity(packet.len());
            for changes in packet {
                let i=u32::from_be_bytes(read(input)) as usize;
                if i==self.slots.len() {self.slots.push(Slot::new(changes.key));}
                let slot=&mut self.slots[i];
                assert_eq!(slot.key,changes.key);
                let mut g=Group::default();
                self.pending=self.pending.checked_add(changes.positions.len() as u64).unwrap();
                for k in changes.positions {
                    let pos=base+k as u64;
                    slot.push(cap,pos,leaves[k],self.empty_tail);
                    g.push(History::atom(pos,leaves[k]));
                }
                normalized.push((changes.key,g.root()));
            }
            if self.pending>=self.base_keys.max(1) as u64 {
                let mut prev=None;
                let mut tree=Frontier::default();
                let mut scratch=Vec::with_capacity(65);
                for _ in 0..self.slots.len() {
                    let idx=u32::from_be_bytes(read(input)) as usize;
                    let slot=&self.slots[idx];
                    assert!(prev.is_none_or(|p|p<slot.key));
                    tree.append(map_leaf(slot.key,slot.head(cap),&mut scratch));
                    prev=Some(slot.key);
                }
                self.base_root=tree.root();
                self.base_keys=self.slots.len();
                self.base_end=base+((j+1).saturating_mul(span).min(count) as u64);
                self.delta=hash(b"BALNONE1");
                self.pending=0;
            } else if !normalized.is_empty() {
                self.delta=balanced::apply(input,self.delta,&normalized,true);
            }
        }
        assert!(input.is_empty());
    }

    pub fn journal(&self,policy:Hash,size:u64,epochs:u32)->Vec<u8> {
        let mut v=b"CPSLOT01".to_vec();
        v.extend_from_slice(&policy);
        v.push(12);
        v.extend_from_slice(&size.to_be_bytes());
        v.extend_from_slice(&self.raw.root());
        v.extend_from_slice(&epochs.to_be_bytes());
        v.extend_from_slice(&self.base_end.to_be_bytes());
        v.extend_from_slice(&u32::try_from(self.base_keys).unwrap().to_be_bytes());
        v.extend_from_slice(&self.cap.unwrap().to_be_bytes());
        v.extend_from_slice(&self.base_root);
        v.extend_from_slice(&self.delta);
        v
    }
}
