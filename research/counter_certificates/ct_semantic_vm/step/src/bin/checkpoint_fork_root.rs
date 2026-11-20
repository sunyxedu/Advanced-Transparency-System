#![no_main]
use risc0_zkvm::{guest::env,sha::{Digest,Impl,Sha256}};
use std::io::Read;
use ct_semantic_step::balance::checkpoint as modes;
risc0_zkvm::guest::entry!(main);

mod carry {include!("../../../checkpoint_carry.rs");}
const POLICY:[u8;32]=include!("../../../policy_id.rs");

fn read<const N:usize>(r:&mut impl Read)->[u8;N] {
    let mut data=[0;N];
    r.read_exact(&mut data).unwrap();
    data
}

fn hash(data:&[u8])->[u8;32] {Impl::hash_bytes(data).as_bytes().try_into().unwrap()}

fn root(id:[u8;32],mode:u8,state:[u8;72],epoch:u32,chain:[u8;32])->Vec<u8> {
    let mut out=b"CPFCERT1".to_vec();
    out.extend_from_slice(&id);
    out.extend_from_slice(&POLICY);
    out.push(mode);
    out.extend_from_slice(&state);
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&chain);
    out
}

fn main() {
    let mut input=env::stdin();
    assert_eq!(&read::<8>(&mut input),b"CPFIN001");
    let id=read(&mut input);
    let mode=read::<1>(&mut input)[0];
    assert!(modes::valid_mode(mode));
    let mut state=read::<72>(&mut input);
    let mut epoch=u32::from_be_bytes(read(&mut input));
    let mut chain=read(&mut input);
    if state[..8]==[0;8] {
        assert_eq!(epoch,0);
        assert_eq!(chain,hash(b"CPCHAIN0"));
        assert_eq!(state[8..40],hash(&[]));
        let domain=modes::empty_domain(mode);
        assert_eq!(state[40..],hash(domain));
    } else {
        assert!(epoch>0);
        env::verify(Digest::from(id),&root(id,mode,state,epoch,chain)[..]).unwrap();
    }
    let n=u32::from_be_bytes(read(&mut input));
    assert!((1..=1<<20).contains(&n));
    for _ in 0..n {
        let length=u32::from_be_bytes(read(&mut input));
        let mut tape=(&mut input).take(u64::from(length));
        let next=ct_semantic_step::balance::checkpoint::transition(&mut tape,|public|{
            chain=carry::add(chain,public,hash);
        });
        assert_eq!(tape.limit(),0);
        assert_eq!(next.len(),185);
        assert_eq!(&next[..8],b"CPSTEP01");
        assert_eq!(next[8..40],POLICY);
        assert_eq!(next[40],mode);
        assert_eq!(next[41..113],state);
        assert!(next[113..121]>state[..8]);
        state.copy_from_slice(&next[113..]);
        epoch=epoch.checked_add(1).unwrap();
    }
    assert_eq!(input.read(&mut [0]).unwrap(),0);
    let size=u64::from_be_bytes(state[..8].try_into().unwrap());
    env::verify(ct_semantic_step::source_id(),&carry::journal(POLICY,size,epoch,chain)[..]).unwrap();
    env::commit_slice(&root(id,mode,state,epoch,chain));
}
