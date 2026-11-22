//! Check a native memory attachment, or also verify all typed split/pause segment claims.
#![no_main]
use risc0_zkvm::{
    guest::env,
    sha::{Digest, Digestible},
    ExitCode, MaybePruned, ReceiptClaim, SystemState,
};
use std::io::Read;

#[path = "../../../../checkpoint_pause.rs"]
mod claims;
#[path = "../../../../native_quilt_check.rs"]
mod core;
mod native;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = wire::Input(&data);
    assert_eq!(r.take(8), b"NQstep01");
    let mode = r.byte();
    assert!(mode <= 2);
    let k = r.u32();
    assert!(k > 0 && k as usize <= r.0.len() / 64);
    let pre = Digest::from(r.hash());
    let post = Digest::from(r.hash());
    assert!(native::canonical(&pre) && native::canonical(&post));
    let tape = r.take(64 * k as usize);
    let mut segment_input = wire::Input(tape);
    let segments: Vec<_> = (0..k)
        .map(|_| {
            let a = Digest::from(segment_input.hash());
            let b = Digest::from(segment_input.hash());
            assert!(native::canonical(&a) && native::canonical(&b));
            (a, b)
        })
        .collect();
    segment_input.done();
    let last_journal = r.field();
    let packet = r.field();
    r.done();
    if mode == 2 {
        // The separate native attachment verifier consumes the same authenticated segment ledger.
        assert!(pre == Digest::ZERO && post == Digest::ZERO && packet.is_empty());
    } else {
        core::verify(pre, post, &segments, packet).unwrap();
    }
    let tag = if mode == 0 {
        assert!(last_journal.is_empty());
        b"NQlink01"
    } else {
        for (i, &(a, b)) in segments.iter().enumerate() {
            let initial = SystemState {
                pc: 0,
                merkle_root: a,
            };
            let terminal = SystemState {
                pc: 0,
                merkle_root: b,
            };
            let claim = if i + 1 == segments.len() {
                claims::paused(initial.digest(), terminal.digest(), last_journal)
            } else {
                ReceiptClaim {
                    pre: MaybePruned::Value(initial),
                    post: MaybePruned::Value(terminal),
                    input: MaybePruned::Value(None),
                    output: MaybePruned::Value(None),
                    exit_code: ExitCode::SystemSplit,
                }
            };
            env::verify_integrity(&claim).unwrap();
        }
        if mode == 1 {
            b"NQpaus01"
        } else {
            b"NQseals1"
        }
    };
    let mut journal = tag.to_vec();
    journal.extend(k.to_be_bytes());
    if mode != 2 {
        journal.extend(pre.as_bytes());
        journal.extend(post.as_bytes());
    }
    journal.extend(wire::hash(tape));
    if mode != 0 {
        journal.extend(wire::hash(last_journal));
    }
    env::commit_slice(&journal);
}
