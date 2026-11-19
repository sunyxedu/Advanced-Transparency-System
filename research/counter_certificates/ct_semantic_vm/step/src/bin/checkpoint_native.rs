//! Native, release-mode execution of exactly the directory predicate used by the proof guest.
//! Each independently checked source assumption is explicit in the input benchmark corpus.
use std::{collections::BTreeMap, env, fs::File, hint::black_box, io::{BufReader,Read}, time::Instant};

fn fixed<const N:usize>(r:&mut impl Read) -> [u8;N] {
    let mut out=[0;N];
    r.read_exact(&mut out).unwrap();
    out
}
fn word(r:&mut impl Read) -> usize {u32::from_le_bytes(fixed(r)) as usize}

struct Case { mode:u8, tape:Vec<u8>, journal:[u8;185] }
struct Batch { source:[u8;124], cases:Vec<Case> }

fn main() {
    let args:Vec<_>=env::args().skip(1).collect();
    assert_eq!(args.len(),2);
    let rounds:usize=args[1].parse().unwrap();
    assert!(rounds>0);
    let mut file=BufReader::new(File::open(&args[0]).unwrap());
    assert_eq!(&fixed::<8>(&mut file),b"CPNAT001");
    let n=word(&mut file);
    assert!((1..=1 << 20).contains(&n));
    let mut batches=Vec::with_capacity(n);
    let mut previous=BTreeMap::<u8,[u8;72]>::new();
    for _ in 0..n {
        let source=fixed::<124>(&mut file);
        let count=usize::from(fixed::<1>(&mut file)[0]);
        assert!((1..=6).contains(&count));
        let mut cases=Vec::new();
        for _ in 0..count {
            let mode=fixed::<1>(&mut file)[0];
            assert!(cases.iter().all(|c:&Case| c.mode!=mode));
            let len=word(&mut file);
            let mut tape=vec![0;len];
            file.read_exact(&mut tape).unwrap();
            let journal=fixed::<185>(&mut file);
            assert_eq!(journal[40],mode);
            let before:[u8;72]=journal[41..113].try_into().unwrap();
            if let Some(old)=previous.insert(mode,journal[113..].try_into().unwrap()) {assert_eq!(old,before);}
            cases.push(Case {mode,tape,journal});
        }
        batches.push(Batch {source,cases});
    }
    assert_eq!(file.read(&mut [0]).unwrap(),0);
    for round in 0..=rounds {
        let mut elapsed=BTreeMap::<u8,u128>::new();
        for (i,batch) in batches.iter().enumerate() {
            for offset in 0..batch.cases.len() {
                let c=&batch.cases[(i+round+offset)%batch.cases.len()];
                let begin=Instant::now();
                let out=ct_semantic_step::balance::checkpoint::transition(black_box(c.tape.as_slice()),
                            |s|assert_eq!(s,&batch.source));
                let duration=begin.elapsed().as_nanos();
                assert_eq!(out,c.journal);
                *elapsed.entry(c.mode).or_default()+=duration;
            }
        }
        if round>0 {
            for (mode,ns) in elapsed {println!("{round} {mode} {ns}");}
        }
    }
}
