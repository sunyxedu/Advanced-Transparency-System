#![no_main]

use risc0_zkvm::{guest::env, sha::{Digest, Impl, Sha256}};
use std::io::Read;

risc0_zkvm::guest::entry!(main);

fn word(reader: &mut impl Read) -> u32 {
    let mut field = [0; 4];
    reader.read_exact(&mut field).unwrap();
    u32::from_be_bytes(field)
}

fn branch(left: Digest, right: Digest) -> Digest {
    let mut pair = [1u8; 65];
    pair[1..33].copy_from_slice(left.as_bytes());
    pair[33..].copy_from_slice(right.as_bytes());
    *Impl::hash_bytes(&pair)
}

fn main() {
    let mut reader = env::stdin();
    let mut domain = [0; 8];
    reader.read_exact(&mut domain).unwrap();
    assert_eq!(&domain, b"RRjob001");
    let count = word(&mut reader);
    assert!(count <= 1 << 24);
    let mut peaks = Vec::new();
    let mut mask = Vec::new();
    let mut raw = Vec::new();
    let mut fact = Vec::new();
    for index in 0..count {
        let n = word(&mut reader) as usize;
        assert!(n <= 4*1024*1024-12);
        let blocks = (n+1)/64;
        mask.resize(blocks.div_ceil(8), 0);
        reader.read_exact(&mut mask).unwrap();
        assert!(mask.iter().any(|v| *v != 0));
        assert!(blocks%8 == 0 || mask.last().unwrap() >> (blocks%8) == 0);
        raw.resize(n+1, 0);
        raw[0] = 0;
        reader.read_exact(&mut raw[1..]).unwrap();
        let original = Impl::hash_bytes(&raw);
        fact.clear();
        fact.reserve(45+mask.len()+n);
        fact.extend_from_slice(b"\0RRobsv01");
        fact.extend_from_slice(original.as_bytes());
        fact.extend_from_slice(&(n as u32).to_be_bytes());
        fact.extend_from_slice(&mask);
        for block in 0..blocks {
            if mask[block/8] & (1 << (block%8)) == 0 {
                fact.extend_from_slice(&raw[(block*64).max(1)..(block+1)*64]);
            }
        }
        fact.extend_from_slice(&raw[(blocks*64).max(1)..]);
        let mut leaf = *Impl::hash_bytes(&fact);
        let mut width = index;
        while width & 1 != 0 {
            leaf = branch(peaks.pop().unwrap(), leaf);
            width >>= 1;
        }
        peaks.push(leaf);
    }
    assert_eq!(reader.read(&mut [0; 1]).unwrap(),0);
    let root = match peaks.pop() {
        None => *Impl::hash_bytes(&[]),
        Some(last) => peaks.into_iter().rev().fold(last, |right,left| branch(left,right)),
    };
    env::commit_slice(b"RRvalid1");
    env::commit_slice(&count.to_be_bytes());
    env::commit_slice(root.as_bytes());
}
