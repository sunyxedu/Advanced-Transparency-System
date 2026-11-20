use super::{bucket,repeated,core::History,routing::{read_row,Small},Row};
use crate::{index::{hash,Frontier,Hash},read};
use std::{io::Read,ops::Range};

type Edge=(Hash,Hash);

pub(super) struct Profile {
    bits:u8,
    domain:Vec<u8>,
    child:Option<Box<Profile>>,
    lower:bucket::Params,
}

impl Profile {
    fn new(bits:u8,tags:u16,terminal:usize,child:Option<Box<Self>>)->Self {
        let mut domain=b"BALPAGE1".to_vec();
        for v in [256,u16::from(bits),1u16<<bits,tags,terminal as u16] {
            domain.extend_from_slice(&v.to_be_bytes());
        }
        if let Some(c)=&child {
            domain.extend_from_slice(&c.domain);
            let inner=hash(&domain);
            domain=b"RPTBTCH1".to_vec();
            domain.extend_from_slice(&inner);
        }
        Self {bits,domain,child,lower:bucket::Params::with_limit(false,terminal)}
    }
    fn legacy()->Self {Self::new(2,40,16,None)}
    pub(super) fn recursive()->Self {
        let base=Self::new(2,40,8,None);
        let inner=Self::new(4,7,8,Some(Box::new(base)));
        Self::new(5,7,8,Some(Box::new(inner)))
    }
    fn fanout(&self)->usize {1usize<<self.bits}
    fn empty(&self)->Local {
        if self.child.is_some() {Local::Repeat(repeated::State::empty())} else {Local::Literal(Vec::new())}
    }
}

enum Local {Literal(Vec<Row>),Repeat(repeated::State)}

pub(super) fn parts(n:usize,capacity:usize)->impl Iterator<Item=Range<usize>> {
    assert!(n>0);
    let k=n.div_ceil(capacity);
    let (small,extra)=(n/k,n%k);
    let mut first=0;
    (0..k).map(move |i|{
        let end=first+small+usize::from(i<extra);
        let span=first..end;
        first=end;
        span
    })
}

fn table(kids:&[Edge],lo:Hash,hi:Option<Hash>)->Hash {
    assert!(kids.len()>=2 && kids[0].0==lo);
    let mut forest=Frontier::default();
    for (i,&(left,child)) in kids.iter().enumerate() {
        let right=kids.get(i+1).map(|k|k.0).or(hi);
        let mut data=b"\0BALEDGE1".to_vec();
        data.extend_from_slice(&(i as u16).to_be_bytes());
        data.extend_from_slice(&left);
        data.push(u8::from(right.is_some()));
        if let Some(stop)=right {
            assert!(left<stop);
            data.extend_from_slice(&stop);
        }
        data.extend_from_slice(&child);
        forest.append(hash(&data));
    }
    forest.root()
}

fn page(p:&Profile,rank:u16,n:usize,local:&Local,edge_root:Hash)->Hash {
    assert!((1..=256).contains(&rank) && (2..=p.fanout()).contains(&n));
    let mut data=p.domain.clone();
    data.extend_from_slice(&rank.to_be_bytes());
    data.extend_from_slice(&(n as u16).to_be_bytes());
    match local {
        Local::Literal(v)=>Small::make(v).encode(&mut data),
        Local::Repeat(state)=>state.encode(p.bits,&mut data),
    }
    data.extend_from_slice(&edge_root);
    hash(&data)
}

fn rebuild(p:&Profile,kids:&[Edge],lo:Hash,hi:Option<Hash>,rank:u16)->Vec<Edge> {
    assert_eq!(kids[0].0,lo);
    let empty=p.empty();
    parts(kids.len(),p.fanout()).map(|range|{
        let upper=kids.get(range.end).map(|v|v.0).or(hi);
        let group=&kids[range];
        (group[0].0,page(p,rank,group.len(),&empty,table(group,group[0].0,upper)))
    }).collect()
}

fn merge(a:&[Row],b:&[Row])->Vec<Row> {
    let (mut i,mut j)=(0,0);
    let mut result=Vec::with_capacity(a.len()+b.len());
    while i<a.len() && j<b.len() {
        if a[i].0<b[j].0 {result.push(a[i]);i+=1;}
        else if b[j].0<a[i].0 {result.push(b[j]);j+=1;}
        else {
            result.push((a[i].0,History::join(a[i].1,b[j].1)));
            i+=1;
            j+=1;
        }
    }
    result.extend_from_slice(&a[i..]);
    result.extend_from_slice(&b[j..]);
    result
}

fn update(input:&mut impl Read,root:Hash,lo:Hash,hi:Option<Hash>,rows:&[Row],level:Option<u16>,
          p:&Profile)->(u16,Vec<Edge>) {
    let tag=read::<1>(input)[0];
    if tag==0 {
        assert!(level.is_none_or(|v|v==0));
        return (0,p.lower.balanced_leaf(input,root,lo,hi,rows));
    }
    assert_eq!(tag,1);
    let rank=u16::from_be_bytes(read(input));
    assert!((1..=256).contains(&rank) && level.is_none_or(|v|v==rank));
    let n=usize::from(read::<1>(input)[0]);
    assert!((2..=p.fanout()).contains(&n));
    let (mut local,take)=if p.child.is_some() {
        let state=repeated::State::read(input,p.bits,n);
        let take=n-usize::from(state.size);
        (Local::Repeat(state),take)
    } else {
        let size=usize::from(read::<1>(input)[0]);
        assert!(size<4);
        let v:Vec<_>=(0..size).map(|_|read_row(input)).collect();
        assert!(v.iter().all(|r|lo<=r.0 && hi.is_none_or(|stop|r.0<stop)));
        (Local::Literal(v),4-size)
    };
    if rows.len()<take {
        let children:Hash=read(input);
        assert_eq!(root,page(p,rank,n,&local,children));
        match &mut local {
            Local::Literal(older)=>for row in rows {
                assert!(older.iter().rev().find(|v|v.0==row.0).is_none_or(|v|v.1.last<row.1.first));
                older.push(*row);
            },
            Local::Repeat(state)=>state.advance(input,rows,p.child.as_ref().unwrap()),
        }
        return (rank,vec![(lo,page(p,rank,n,&local,children))]);
    }
    let edges:Vec<Edge>=(0..n).map(|i|(if i==0 {lo} else {read(input)},read(input))).collect();
    assert_eq!(root,page(p,rank,n,&local,table(&edges,lo,hi)));
    let mut older=match local {
        Local::Literal(v)=>v,
        Local::Repeat(state)=>state.close(input,lo,hi),
    };
    older.extend_from_slice(&rows[..take]);
    older.sort_by_key(|v|v.0);
    let next=merge(&bucket::collapse(&older),&rows[take..]);
    let mut kids=Vec::new();
    let mut at=0;
    for (i,&(start,h)) in edges.iter().enumerate() {
        let stop=edges.get(i+1).map(|v|v.0).or(hi);
        let first=at;
        while at<next.len() && stop.is_none_or(|s|next[at].0<s) {
            assert!(start<=next[at].0);
            at+=1;
        }
        if first==at {
            kids.push((start,h));
        } else {
            kids.extend(update(input,h,start,stop,&next[first..at],Some(rank-1),p).1);
        }
    }
    assert_eq!(at,next.len());
    (rank,rebuild(p,&kids,lo,hi,rank))
}

pub(super) fn sorted(input:&mut impl Read,p:&Profile,root:Hash,rows:&[Row])->Hash {
    if rows.is_empty() {return root;}
    assert!(rows.windows(2).all(|v|v[0].0<v[1].0));
    let (mut rank,mut current)=update(input,root,[0;32],None,rows,None,p);
    while current.len()>1 {
        rank+=1;
        current=rebuild(p,&current,[0;32],None,rank);
    }
    current[0].1
}

pub(super) fn apply(input:&mut impl Read,root:Hash,rows:&[Row],recursive:bool)->Hash {
    if rows.is_empty() {return root;}
    let p=if recursive {Profile::recursive()} else {Profile::legacy()};
    let mut ordered=rows.to_vec();
    ordered.sort_unstable_by_key(|v|v.0);
    sorted(input,&p,root,&ordered)
}
