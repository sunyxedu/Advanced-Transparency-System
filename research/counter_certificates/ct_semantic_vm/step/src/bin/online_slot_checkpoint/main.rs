//! Prove the exact authenticated mutable slot checkpoint from the original cumulative source at this cutoff.
#![no_main]

use risc0_zkvm::{guest::env, sha::Digest};
use std::collections::{BTreeMap,BTreeSet};
use std::io::Read;

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
pub mod index { pub use super::wire::{hash,Hash}; }
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod original;
#[path = "../../../../checkpoint_carry.rs"]
mod carry;
mod kernel;
mod patricia;
use wire::{h,hash,Hash,Input};

#[derive(Default)]
struct Forest(Vec<(u32,Hash)>);

impl Forest {
    fn push(&mut self, mut height:u32, mut node:Hash) {
        while self.0.last().is_some_and(|(v,_)| *v==height) {
            node=h(&[1],&[&self.0.pop().unwrap().1,&node]);
            height+=1;
        }
        assert!(self.0.last().is_none_or(|(v,_)| *v>height));
        self.0.push((height,node));
    }
    fn root(&self)->Hash {
        self.0.iter().rev().map(|(_,v)|*v).reduce(|right,left|h(&[1],&[&left,&right]))
            .unwrap_or_else(||hash(b""))
    }
}

fn occurrence(r: &mut Input) -> original::History {
    let tag=r.byte();
    let first=r.u64();
    let (last,count)=match tag {0=>(first,1),1=>(r.u64(),r.u64()),_=>panic!("unknown occurrence encoding")};
    let v=original::History {first,last,count,root:r.hash()};
    v.check();
    assert_eq!(tag==0,v.count==1);
    v
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input=Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r=Input(&input);
    assert_eq!(r.take(8),b"OSinput1");
    let (bits,scope,policy,initial,image)=r.profile();
    assert!((1..=60).contains(&bits) && initial==hash(b"CPCHAIN0"));
    let mut authorities=Vec::new();
    for tag in [b"BIclaim1",b"BGclaim2"] {
        let prior_image=r.hash();
        let journal=r.field();
        assert!(journal.len()>=74 && &journal[..8]==tag && journal[8]==2 && journal[9]==bits
                && journal[10..42]==scope && journal[42..74]==image);
        env::verify(Digest::from(prior_image),journal).unwrap();
        authorities.extend(prior_image);
        authorities.extend(hash(journal));
    }
    let epochs=r.u32();
    assert!(epochs>0 && u64::from(epochs)<1u64<<bits);
    let mut size=0u64;
    let mut chain=initial;
    let mut raw=Forest::default();
    let mut issued=Forest::default();
    let mut directory:Option<Box<patricia::Tree>>=None;
    let mut keys=BTreeMap::new();
    let front=hash(b"OSemptyF");
    let bag=hash(b"OSemptyB");
    let empty=hash(b"BMEMPTY1");
    let mut view=Vec::new();
    for epoch in 1..=epochs {
        let base=size;
        let length=r.u32();
        let count=r.u32();
        assert!((1..=1<<20).contains(&length));
        let end=base.checked_add(u64::from(length)).unwrap();
        let mut tiles=Vec::new();
        for width in original::widths(base,u64::from(length)) {
            let node=r.hash();
            raw.push(width.ilog2(),node);
            tiles.push(node);
        }
        assert!((count as usize)<=r.0.len()/73);
        let mut observed=BTreeSet::new();
        let mut rows=Vec::new();
        for _ in 0..count {
            let key=r.hash();
            let group=occurrence(&mut r);
            assert!(observed.insert(key) && base<=group.first && group.last<end);
            let state=keys.entry(key).or_insert_with(||kernel::Key::new(front,bag));
            let updated=state.update(&scope,&key,group);
            directory=Some(patricia::Tree::put(directory,key,updated));
            rows.push((key,group));
        }
        let statement=original::statement(policy,base,u64::from(length),&tiles,&rows);
        chain=carry::add(chain,statement.as_slice().try_into().unwrap(),hash);
        size=end;
        view.clear();
        view.extend(u64::from(epoch).to_be_bytes());
        view.extend(size.to_be_bytes());
        view.extend(raw.root());
        view.extend(chain);
        view.extend(directory.as_ref().map_or(empty,|v|*v.digest()));
        issued.push(0,h(&[0],&[b"OSissue1",&scope,&view]));
    }
    r.done();
    env::verify(Digest::from(image),&carry::journal(policy,size,epochs,chain)[..]).unwrap();
    let mut claim=b"OSseal01".to_vec();
    claim.extend(image);
    claim.extend(policy);
    claim.extend(scope);
    claim.extend(view);
    claim.extend(issued.root());
    claim.extend(authorities);
    env::commit_slice(&claim);
}
