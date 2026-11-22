// The strong variant checks both supplied native journal projections during guest execution.
use crate::wire::{hash,Hash,Input};

#[derive(Copy,Clone,PartialEq,Eq,Debug)]
pub struct Cut {pub epoch:u64,pub size:u64,pub raw:Hash,pub chain:Hash}

fn end(r:&mut Input,ordinary:bool)->(Cut,Hash){
    let epoch=r.u64();
    let (size,raw,chain)=if ordinary {
        let size=r.u64();let raw=r.hash();r.hash();(size,raw,r.hash())
    } else {
        r.hash();assert_eq!(r.byte(),b'C');
        let size=r.u64();r.u64();r.u64();let raw=r.hash();let chain=r.hash();r.hash();r.hash();
        (size,raw,chain)
    };
    (Cut{epoch,size,raw,chain},r.hash())
}

pub fn read(data:&[u8])->(bool,(u8,Hash,Hash),Cut){
    let mut r=Input(data);
    let ordinary=match r.take(8){b"BIclaim1"=>true,b"BGclaim2"=>false,_=>panic!("unrecognized native source")};
    assert_eq!(r.byte(),2);let bits=r.byte();assert!((1..64).contains(&bits));
    let profile=(bits,r.hash(),r.hash());
    let (first,history)=end(&mut r,ordinary);
    assert_eq!(first,Cut{epoch:0,size:0,raw:hash(b""),chain:hash(b"CPCHAIN0")});
    assert_eq!(history,hash(b""));
    let (last,_)=end(&mut r,ordinary);
    assert!(0<last.epoch && last.epoch<1u64<<bits);
    r.done();
    (ordinary,profile,last)
}
