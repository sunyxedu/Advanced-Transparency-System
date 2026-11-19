use super::{bucket,core::History,routing::{read_row,Small},Row};
use crate::{index::{hash,Frontier,Hash},read};
use std::{io::Read,ops::Range};

const DOMAIN:&[u8]=b"BALPAGE1\x01\x00\x00\x02\x00\x04\x00\x28\x00\x10";
type Edge=(Hash,Hash);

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
    assert!((2..=4).contains(&kids.len()) && kids[0].0==lo);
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

fn page(rank:u16,n:usize,local:Small,edge_root:Hash)->Hash {
    assert!((1..=256).contains(&rank) && (2..=4).contains(&n));
    let mut data=DOMAIN.to_vec();
    data.extend_from_slice(&rank.to_be_bytes());
    data.extend_from_slice(&(n as u16).to_be_bytes());
    local.encode(&mut data);
    data.extend_from_slice(&edge_root);
    hash(&data)
}

fn rebuild(kids:&[Edge],lo:Hash,hi:Option<Hash>,rank:u16)->Vec<Edge> {
    assert_eq!(kids[0].0,lo);
    parts(kids.len(),4).map(|range|{
        let upper=kids.get(range.end).map(|v|v.0).or(hi);
        let group=&kids[range];
        (group[0].0,page(rank,group.len(),Small::Empty,table(group,group[0].0,upper)))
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
          lower:&bucket::Params)->(u16,Vec<Edge>) {
    let tag=read::<1>(input)[0];
    if tag==0 {
        assert!(level.is_none_or(|v|v==0));
        return (0,lower.balanced_leaf(input,root,lo,hi,rows));
    }
    assert_eq!(tag,1);
    let rank=u16::from_be_bytes(read(input));
    assert!((1..=256).contains(&rank) && level.is_none_or(|v|v==rank));
    let n=usize::from(read::<1>(input)[0]);
    let old_size=usize::from(read::<1>(input)[0]);
    assert!((2..=4).contains(&n) && old_size<4);
    let mut older:Vec<Row>=(0..old_size).map(|_|read_row(input)).collect();
    assert!(older.iter().all(|r|lo<=r.0 && hi.is_none_or(|stop|r.0<stop)));
    let local=Small::make(&older);
    let take=4-old_size;
    if rows.len()<take {
        let children:Hash=read(input);
        assert_eq!(root,page(rank,n,local,children));
        for row in rows {
            assert!(older.iter().rev().find(|v|v.0==row.0).is_none_or(|v|v.1.last<row.1.first));
            older.push(*row);
        }
        return (rank,vec![(lo,page(rank,n,Small::make(&older),children))]);
    }
    let edges:Vec<Edge>=(0..n).map(|i|(if i==0 {lo} else {read(input)},read(input))).collect();
    assert_eq!(root,page(rank,n,local,table(&edges,lo,hi)));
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
            kids.extend(update(input,h,start,stop,&next[first..at],Some(rank-1),lower).1);
        }
    }
    assert_eq!(at,next.len());
    (rank,rebuild(&kids,lo,hi,rank))
}

pub(super) fn apply(input:&mut impl Read,root:Hash,rows:&[Row])->Hash {
    if rows.is_empty() {return root;}
    let mut sorted=rows.to_vec();
    sorted.sort_unstable_by_key(|v|v.0);
    assert!(sorted.windows(2).all(|w|w[0].0<w[1].0));
    let (mut rank,mut current)=update(input,root,[0;32],None,&sorted,None,&bucket::Params::new(false));
    while current.len()>1 {
        rank+=1;
        current=rebuild(&current,[0;32],None,rank);
    }
    current[0].1
}
