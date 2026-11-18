use std::{fs, time::Instant};
use anyhow::{bail, ensure, Result};
use risc0_zkvm::sha::{Impl,Sha256};
use super::{decode_receipt, expected_image, verify};

fn integer(input: &mut &[u8]) -> Result<usize> {
    let mut value=0usize;
    for shift in 0..5 {
        let Some((&byte,tail))=input.split_first() else { bail!("missing proof integer") };
        *input=tail;
        value |= usize::from(byte & 127) << (7*shift);
        if byte<128 {
            ensure!(shift==0 || byte!=0,"noncanonical proof integer");
            return Ok(value);
        }
    }
    bail!("long proof integer")
}
fn take<'a>(data: &mut &'a [u8], length: usize) -> Result<&'a [u8]> {
    ensure!(length<=data.len(),"truncated map proof");
    let (head,rest)=data.split_at(length);
    *data=rest;
    Ok(head)
}
fn key(k: &[u8]) -> bool {
    (1..=1024).contains(&k.len()) && k.iter().all(|b|(33..=126).contains(b))
}
fn side(k: &[u8],bit: usize) -> u8 {
    let i=bit/8;
    k.get(i).copied().unwrap_or(if i==k.len(){0}else{255})>>(7-bit%8)&1
}
fn sha(data: &[u8]) -> [u8;32] {
    Impl::hash_bytes(data).as_bytes().try_into().unwrap()
}
fn absence(root: &[u8],target: &[u8],proof: &[u8]) -> Result<()> {
    ensure!(key(target),"invalid target key");
    if proof.is_empty() {
        ensure!(root==sha(&[]),"unexpected empty map path");
        return Ok(());
    }
    let mut data=proof;
    let klen=integer(&mut data)?;
    let actual=take(&mut data,klen)?;
    ensure!(key(actual) && actual!=target,"expected a different true leaf");
    ensure!(integer(&mut data)?==32,"invalid value root length");
    take(&mut data,32)?;
    let mut leaf=vec![0u8];
    leaf.extend_from_slice(&proof[..proof.len()-data.len()]);
    let mut node=sha(&leaf);
    let mut prior=8193;
    while !data.is_empty() {
        let encoded=data;
        let bit=integer(&mut data)?;
        ensure!(bit<prior && side(actual,bit)==side(target,bit),"wrong route");
        let length=encoded.len()-data.len();
        let sibling=take(&mut data,32)?;
        let mut body=Vec::with_capacity(67);
        body.push(1);
        body.extend_from_slice(&encoded[..length]);
        if side(actual,bit)==0 {body.extend_from_slice(&node);body.extend_from_slice(sibling);}
        else {body.extend_from_slice(sibling);body.extend_from_slice(&node);}
        node=sha(&body);
        prior=bit;
    }
    ensure!(node==root,"nonmembership root mismatch");
    Ok(())
}

pub fn measure(args: &[String]) -> Result<()> {
    let [id, proof,policy,n,raw_root,target,map_proof] =args else {
        bail!("absence-bench IMAGE RECEIPT POLICY SIZE ORIGINAL_ROOT TARGET KEY_PATH");
    };
    let image=expected_image(id)?;
    let source=hex::decode(raw_root)?;
    let mapper=hex::decode(policy)?;
    let size=n.parse::<u64>()?.to_be_bytes();
    let encoded=fs::read(proof)?;
    let opening=fs::read(map_proof)?;
    let mut times=Vec::new();
    for _ in 0..12 {
        let start=Instant::now();
        let receipt=decode_receipt(&encoded)?;
        verify(&receipt,image)?;
        let j=&receipt.journal.bytes;
        ensure!(j.len()==144 && (&j[..8]==b"CTCHAIN2" || &j[..8]==b"CTVX0001") && j[8..40]==mapper
                && j[40..48]==size && j[48..80]==source,"source does not open the configured original checkpoint");
        absence(&j[80..112],target.as_bytes(),&opening)?;
        times.push(start.elapsed().as_secs_f64()*1e6);
    }
    println!("{{\"receipt_bytes\":{},\"mpt_bytes\":{},\"microseconds\":{:?}}}",encoded.len(),opening.len(),times);
    Ok(())
}
