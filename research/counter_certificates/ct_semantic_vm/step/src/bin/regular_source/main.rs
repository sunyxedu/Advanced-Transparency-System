//! Evaluate the exact registered singleton WASM template from its canonical transition table.
#![no_main]
use risc0_zkvm::guest::env;
use std::io::{Cursor, Read};
#[allow(dead_code)]
#[path = "../../../../guest/src/index.rs"]
mod index;
#[allow(dead_code)]
#[path = "../../../../source_frame.rs"]
mod source;

risc0_zkvm::guest::entry!(main);
const TEMPLATE: &[u8] = include!("template_bytes.rs");

fn integer(out:&mut Vec<u8>, mut n:usize) {
    while n>=128 { out.push(128|(n as u8&127)); n>>=7; }
    out.push(n as u8);
}
fn table_segment(out:&mut Vec<u8>, address: &[u8], value:&[u8]) {
    out.extend([0,0x41]); out.extend(address); out.push(0x0b);
    integer(out,value.len()); out.extend(value);
}
fn policy_id(accept:&[u8],rules:&[u8]) -> index::Hash {
    let mut data=vec![2];
    table_segment(&mut data,&[0x80,0x02],accept);
    table_segment(&mut data,&[0x80,0x20],rules);
    let mut module=TEMPLATE.to_vec(); module.push(11); integer(&mut module,data.len()); module.extend(data);
    index::hash(&module)
}
fn project(raw:&[u8], accept:&[u8], rules:&[u8], sinks:&[bool]) -> Option<Vec<u8>> {
    let mut state=0usize;
    let mut key=Vec::new();
    for &byte in raw {
        if sinks[state] {break;}
        let at=(state*256+usize::from(byte))*2;
        state=usize::from(rules[at]);
        let action=rules[at+1];
        if action!=0 {
            if key.len()==1024 || !(0x21..=0x7e).contains(&byte) {return None;}
            key.push(if action==2 {byte.to_ascii_lowercase()} else {byte});
        }
    }
    (accept[state]!=0 && !key.is_empty()).then_some(key)
}
fn main() {
    let mut input=env::stdin(); let mut tag=[0;8]; input.read_exact(&mut tag).unwrap(); assert_eq!(&tag,b"RGtrace1");
    let mut count=[0;1]; input.read_exact(&mut count).unwrap(); let states=usize::from(count[0]); assert!((1..=64).contains(&states));
    let mut accept=vec![0;states]; input.read_exact(&mut accept).unwrap(); assert!(accept.iter().all(|b|*b<=1));
    let mut rules=vec![0;states*512]; input.read_exact(&mut rules).unwrap();
    let mut sinks=vec![true;states];
    for (s,t) in rules.chunks_exact(512).enumerate() {for transition in t.chunks_exact(2) {
        assert!(usize::from(transition[0])<states && transition[1]<=2);
        sinks[s]&=usize::from(transition[0])==s && transition[1]==0;
    }}
    let id=policy_id(&accept,&rules); let epochs=source::word(&mut input); assert!(epochs>0);
    let mut at=0u64; let mut chain=index::hash(b"CPCHAIN0");
    for _ in 0..epochs {
        let len=source::word(&mut input) as usize; assert!(len<=64*1024*1024);
        let mut bytes=vec![0;len]; input.read_exact(&mut bytes).unwrap(); let mut frame=Cursor::new(bytes);
        let mut base=[0;8]; frame.read_exact(&mut base).unwrap(); assert_eq!(u64::from_be_bytes(base),at);
        let (n,tree_catalogue)=source::count_and_catalogue(&mut frame); assert!(!tree_catalogue);
        let journal=source::frame(&mut frame,id,at,n,false,|raw,position,raw_leaf,events| {
            if let Some(key)=project(raw,&accept,&rules,&sinks) {events.push(index::Occurrence{key,position,raw_leaf});}
        });
        let mut step=b"CPCHAIN1".to_vec(); step.extend(chain); step.extend(journal); chain=index::hash(&step);
        at=at.checked_add(u64::from(n)).unwrap();
    }
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    let mut public=b"CPCARRY1".to_vec(); public.extend(id); public.extend(at.to_be_bytes());
    public.extend(epochs.to_be_bytes()); public.extend(chain); env::commit_slice(&public);
}
