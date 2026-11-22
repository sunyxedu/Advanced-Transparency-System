//! Run the Python-generated positive and negative transcripts against the exact RV guest shape functions.
use std::{env,fs};

#[allow(dead_code)]
#[path="../../../step/src/bin/monotone_graph/wire.rs"]
mod wire;
#[allow(dead_code)]
#[path="../../../step/src/bin/sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path="../../../step/src/bin/causal_cover/shape.rs"]
mod shape;

fn check(tag:u8,bytes:&[u8]) {
    let mut r=wire::Input(bytes);
    match tag {
        0=>{
            let tape=r.field();let proof=r.field();let old=shape::Shape::parse(&mut r);
            let inserted=r.u32() as usize;let want=shape::Shape::parse(&mut r);
            assert_eq!(shape::apply(tape,proof,old,inserted),want);
        }
        1=>{
            let tape=r.field();let old=edit::Node(r.u64(),r.hash());let prior=shape::Shape::parse(&mut r);
            let want=edit::Node(r.u64(),r.hash());let current=shape::Shape::parse(&mut r);
            let (new,s)=shape::freeze(tape,old,prior);assert!(new==want);assert_eq!(s,current);
        }
        _=>panic!("unknown shape diagnostic"),
    }
    r.done();
}

fn main() {
    let files:Vec<_>=env::args().skip(1).collect();assert!(!files.is_empty(),"expected fixture files");
    std::panic::set_hook(Box::new(|_|{}));
    for path in files {
        let data=fs::read(&path).unwrap();let mut r=wire::Input(&data);assert_eq!(r.take(8),b"SHtest01");
        let mut rejected=0;let count=r.u32();
        for i in 0..count {
            let tag=r.byte();let negative=r.byte();assert!(negative<2);let bytes=r.field();
            assert_eq!(std::panic::catch_unwind(||check(tag,bytes)).is_err(),negative==1,"different shape result: {path} {i}");
            rejected+=u32::from(negative);
        }
        r.done();println!("{path} {} accepted {rejected} rejected",count-rejected);
    }
}
