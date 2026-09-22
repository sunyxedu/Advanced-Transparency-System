//! Encoding microbenchmarks only; this binary implements no log or verifier.
use ats_delayed_radix_experiment::Summary;
use sha2::{Digest,Sha384};
use std::{hint::black_box,time::Instant};
use serde_json::json;

const CONTEXT: [u8;32] = [0x43;32];
const KINDS: [&str;5] = ["sized_binary","sized_ternary","canonical_binary","canonical_ternary","canonical_checkpoint"];

fn branch(children: &[Summary]) -> [u8;48] {
    assert!(matches!(children.len(),2|3));
    let mut h = Sha384::new();
    h.update([if children.len()==2 {1} else {3}]);
    for child in children { h.update(child.digest); }
    h.finalize().into()
}
fn checkpoint(context: &[u8;32], levels:u8, kind:u8, n:u64, inner:&[u8;48]) -> [u8;48] {
    let mut h = Sha384::new();
    h.update(b"\x04ATS1");
    h.update(context);
    h.update([levels,kind]);
    h.update(n.to_be_bytes());
    h.update(inner);
    h.finalize().into()
}
fn execute(kind:usize,iterations:u64) -> [u8;48] {
    let mut children = [Summary {size:1,digest:[0x77;48]};3];
    for i in 0..iterations {
        children[0].digest = match kind {
            0 => Summary::join(black_box(&CONTEXT),black_box(&children[..2])).unwrap().digest,
            1 => Summary::join(black_box(&CONTEXT),black_box(&children[..3])).unwrap().digest,
            2 => branch(black_box(&children[..2])),
            3 => branch(black_box(&children[..3])),
            4 => checkpoint(black_box(&CONTEXT),1,3,black_box(i+1),black_box(&children[0].digest)),
            _ => unreachable!(),
        };
    }
    black_box(children[0].digest)
}
fn hex(value:&[u8]) -> String { value.iter().map(|b|format!("{b:02x}")).collect() }
fn main() {
    let args:Vec<_> = std::env::args().collect();
    let iterations:u64 = args.get(1).map_or(500_000,|s|s.parse().unwrap());
    let repetitions:usize = args.get(2).map_or(9,|s|s.parse().unwrap());
    assert!(iterations>0 && repetitions>0);
    for kind in 0..KINDS.len() { execute(kind,4096); }
    let mut rows = Vec::new();
    for repetition in 0..repetitions {
        for offset in 0..KINDS.len() {
            let kind = (repetition+offset)%KINDS.len();
            let begin = Instant::now();
            let digest = execute(kind,iterations);
            let elapsed = begin.elapsed().as_nanos();
            rows.push(json!({"kind":KINDS[kind],"repetition":repetition,"iterations":iterations,
                "nanoseconds_per_hash":elapsed as f64/iterations as f64,"final_digest":hex(&digest)}));
        }
    }
    println!("{}",json!({"scope":"synthetic dependent hash encodings, not a native canonical log benchmark","rows":rows}));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats_match_independent_python_vectors() {
        let vectors:serde_json::Value = serde_json::from_str(include_str!("../vectors.json")).unwrap();
        let children = [Summary::leaf(&CONTEXT,b"A"),Summary::leaf(&CONTEXT,b"B"),Summary::leaf(&CONTEXT,b"C")];
        for arity in [2,3] {
            let key = arity.to_string();
            assert_eq!(hex(&branch(&children[..arity])),vectors["canonical_branches"][&key].as_str().unwrap());
            assert_eq!(hex(&Summary::join(&CONTEXT,&children[..arity]).unwrap().digest),vectors["sized_branches"][&key].as_str().unwrap());
        }
        let inner = branch(&children);
        assert_eq!(hex(&checkpoint(&CONTEXT,1,3,3,&inner)),vectors["checkpoint"].as_str().unwrap());
    }
}
