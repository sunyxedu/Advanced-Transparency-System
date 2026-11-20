use crate::{balance::belt::{Item,PAYLOAD}, index::{hash,Hash},read};
use super::Row;
use std::io::Read;

include!("repeat_shapes.rs");

#[derive(Clone,Copy,PartialEq,Eq)]
struct Span {start:u8,shape:u8}

impl Span {
    fn root(n:u8)->Self { Self{start:0,shape:ROOTS[usize::from(n)]} }
    fn size(self)->u8 { SHAPES[usize::from(self.shape)].0 }
    fn stop(self)->u8 { self.start+self.size() }

    fn children(self)->(Self,Self) {
        let (_,_,l,r)=SHAPES[usize::from(self.shape)];
        assert_ne!(l,255);
        let left=Self{start:self.start,shape:l};
        (left,Self{start:left.stop(),shape:r})
    }
    fn item(self,digest:Hash)->Item {
        let (size,perfect,_,_)=SHAPES[usize::from(self.shape)];
        Item{size:u32::from(size),perfect,digest}
    }
}

pub(super) fn leaf(row:Row)->Hash {
    let mut body=Vec::with_capacity(97);
    body.extend_from_slice(b"\0RPTINPUT");
    body.extend_from_slice(&row.0);
    row.1.full(&mut body);
    hash(&body)
}

fn expand(stack:&mut Vec<Span>) {
    let (left,right)=stack.pop().unwrap().children();
    stack.push(right);
    stack.push(left);
}

fn restore(span:Span,pieces:&[(Span,Item)],next:&mut usize)->Item {
    if let Some((s,item))=pieces.get(*next) {
        if *s==span {
            *next+=1;
            return *item;
        }
    }
    let (l,r)=span.children();
    PAYLOAD.join(restore(l,pieces,next),restore(r,pieces,next))
}

pub(super) fn append(input:&mut impl Read,count:u8,old:Hash,value:Hash)->Hash {
    let after=Span::root(count+1);
    let added=Span{start:count,shape:0};
    if count==0 {
        assert_eq!(old,PAYLOAD.empty());
        return PAYLOAD.root(Some(added.item(value)));
    }
    let before=Span::root(count);
    let (mut left,mut right)=(vec![before],vec![after]);
    let mut pieces=Vec::new();
    while let Some(&a)=left.last() {
        let b=*right.last().unwrap();
        assert_eq!(a.start,b.start);
        if a==b {
            pieces.push((a,a.item(read(input))));
            left.pop();
            right.pop();
        } else if a.stop()<b.stop() {
            expand(&mut right);
        } else {
            expand(&mut left);
        }
    }
    assert!(right.as_slice()==[added]);
    let mut cursor=0;
    assert_eq!(old,PAYLOAD.root(Some(restore(before,&pieces,&mut cursor))));
    assert_eq!(cursor,pieces.len());
    pieces.push((added,added.item(value)));
    cursor=0;
    let root=PAYLOAD.root(Some(restore(after,&pieces,&mut cursor)));
    assert_eq!(cursor,pieces.len());
    root
}

pub(super) fn full(rows:&[Row])->Hash {
    fn build(span:Span,rows:&[Row])->Item {
        if span.size()==1 {
            return span.item(leaf(rows[usize::from(span.start)]));
        }
        let (l,r)=span.children();
        PAYLOAD.join(build(l,rows),build(r,rows))
    }
    if rows.is_empty() { return PAYLOAD.empty(); }
    PAYLOAD.root(Some(build(Span::root(u8::try_from(rows.len()).unwrap()),rows)))
}
