//! Verify the original segment STARKs themselves and attach their actual raw memory roots.
#![no_main]
use risc0_circuit_rv32im::{verify, Rv32imV2Claim};
use risc0_zkvm::{
    guest::env,
    sha::{Digest, Digestible},
    ExitCode, MaybePruned, Output,
};
use std::io::Read;
#[allow(dead_code)]
#[path = "../../../../native_quilt_check.rs"]
mod core;
#[path = "../scoped_native_anchor/native.rs"]
mod native;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut input = Vec::new();
    env::stdin().read_to_end(&mut input).unwrap();
    let mut r = wire::Input(&input);
    assert_eq!(r.take(8), b"NQrawi01");
    let halt = r.byte();
    assert!(halt <= 1);
    let k = r.u32();
    assert!(k > 0 && k as usize <= r.0.len() / 64);
    let pre = Digest::from(r.hash());
    let post = Digest::from(r.hash());
    let tape = r.take(k as usize * 64);
    let mut list = wire::Input(tape);
    let roots: Vec<_> = (0..k)
        .map(|_| (Digest::from(list.hash()), Digest::from(list.hash())))
        .collect();
    let journal = r.field();
    let output = Output {
        journal: MaybePruned::Pruned(journal.digest()),
        assumptions: MaybePruned::Pruned(Digest::ZERO),
    }
    .digest();
    core::verify(pre, post, &roots, r.field()).unwrap();
    for (i, &(a, b)) in roots.iter().enumerate() {
        let bytes = r.field();
        assert!(bytes.len() % 4 == 0 && !bytes.is_empty());
        let seal: Vec<_> = bytes
            .chunks_exact(4)
            .map(|p| u32::from_le_bytes(p.try_into().unwrap()))
            .collect();
        verify(&seal).unwrap();
        let raw = Rv32imV2Claim::decode(&seal).unwrap();
        assert!(raw.input == Digest::ZERO && (raw.pre_state, raw.post_state) == (a, b));
        if i + 1 == roots.len() {
            let exit = raw.terminate_state.unwrap();
            let expected = if halt == 1 {
                ExitCode::Halted(0)
            } else {
                ExitCode::Paused(0)
            };
            assert_eq!(
                ExitCode::from_pair(exit.a0.into(), exit.a1.into()).unwrap(),
                expected
            );
            assert_eq!(raw.output, Some(output));
        } else {
            assert!(raw.terminate_state.is_none() && raw.output.is_none());
        }
    }
    r.done();
    let mut result = b"NQrawp01".to_vec();
    result.push(halt);
    result.extend(k.to_be_bytes());
    result.extend(pre.as_bytes());
    result.extend(post.as_bytes());
    result.extend(wire::hash(tape));
    result.extend(wire::hash(journal));
    env::commit_slice(&result);
}
