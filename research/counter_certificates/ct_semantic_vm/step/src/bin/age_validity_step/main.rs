//! Roll forward an original source and its chronological validity catalogue without reprocessing the old occurrence list.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::{collections::BTreeSet, io::Read};
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../sorted_edit_source/edit.rs"]
mod edit;
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
#[allow(dead_code)]
#[path = "../historical_layout_source/terms.rs"]
mod terms;
#[allow(dead_code)]
#[path = "../sorted_edit_source/transition.rs"]
mod transition;
mod update;
use transition::{Cut, Peaks};
use wire::{h, hash, Hash, Input};

fn previous(
    r: &mut Input,
    self_id: Hash,
    base: Hash,
    flat: Hash,
    policy: Hash,
) -> (Cut, u32, u32, u64, Hash, bool) {
    let mode = r.byte();
    if mode == 0 {
        return (
            Cut::genesis(),
            0,
            0,
            1,
            h(b"AVgap1", &[&[0], &0u64.to_be_bytes(), &0u64.to_be_bytes()]),
            false,
        );
    }
    assert!(mode <= 2);
    let journal = r.field();
    env::verify(
        Digest::from(if mode == 1 { base } else { self_id }),
        journal,
    )
    .unwrap();
    let mut p = Input(journal);
    if mode == 2 {
        let tag = p.take(8);
        assert!(tag == b"AVlive01" || tag == b"AVwork01");
        assert_eq!((p.hash(), p.hash(), p.hash()), (self_id, base, flat));
    }
    let tag = p.take(8);
    let core = tag == b"AVcore01";
    assert!(tag == b"AVclm001" || mode == 2 && core);
    let source = p.byte();
    assert!(source <= 1 && (mode != 2 || source == 1));
    assert_eq!(p.byte(), 0);
    assert_eq!(p.hash(), if source == 0 { flat } else { [0; 32] });
    assert_eq!(p.hash(), policy);
    let mut cut = Cut::genesis();
    cut.epoch = p.u32();
    cut.size = p.u64();
    cut.raw = p.hash();
    cut.chain = p.hash();
    assert!(cut.epoch > 0 && u64::from(cut.epoch) <= cut.size);
    let count = p.u32();
    let keys = p.u32();
    let n = p.u64();
    let root = p.hash();
    assert!(keys <= count && n == 1 + u64::from(count) + 2 * u64::from(keys));
    if !core {
        let refs = p.byte();
        assert!((1..=2).contains(&refs));
        p.take(usize::from(refs) * 64);
    }
    p.done();
    (cut, count, keys, n, root, core)
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"AVupd001");
    let image = r.hash();
    let bootstrap = r.hash();
    let flat = r.hash();
    let policy = r.hash();
    let (mut cut, prior_count, old_keys, n, before, core) =
        previous(&mut r, image, bootstrap, flat, policy);
    let old_size = cut.size;
    let mut raw = Peaks::resume(&mut r, old_size, cut.raw);
    let frames = r.u32();
    let add = r.u32();
    let count = prior_count.checked_add(add).unwrap();
    let mut rows = Vec::new();
    let mut old = None;
    for _ in 0..add {
        let k = r.hash();
        let p = r.u64();
        let v = r.hash();
        assert!(p >= old_size && old.is_none_or(|a| a < (k, p)));
        rows.push((k, p, v));
        old = Some((k, p));
    }
    let mut seen = vec![false; add as usize];
    for _ in 0..frames {
        terms::frame(&mut r, &mut cut, &mut raw, policy, &rows, &mut seen);
    }
    assert!(seen.iter().all(|&s| s));
    let mut prior = None;
    let mut order = Vec::new();
    for _ in 0..add {
        let i = r.u32() as usize;
        let p = rows[i].1;
        assert!(prior.is_none_or(|a| a < (p, i)));
        prior = Some((p, i));
        order.push(i);
    }
    let (keys, root) = update::apply(&mut r, n, old_keys, before, old_size, &rows, &order);
    let refs = r.byte();
    assert!(refs <= 2 && cut.epoch > 0 && (frames > 0 || core && refs > 0));
    let mut out = if refs == 0 {
        b"AVwork01".to_vec()
    } else {
        b"AVlive01".to_vec()
    };
    out.extend(image);
    out.extend(bootstrap);
    out.extend(flat);
    out.extend(if refs == 0 { b"AVcore01" } else { b"AVclm001" });
    out.extend([1, 0]);
    out.extend([0u8; 32]);
    out.extend(policy);
    out.extend(cut.epoch.to_be_bytes());
    out.extend(cut.size.to_be_bytes());
    out.extend(cut.raw);
    out.extend(cut.chain);
    out.extend(count.to_be_bytes());
    out.extend(keys.to_be_bytes());
    out.extend((1 + u64::from(count) + 2 * u64::from(keys)).to_be_bytes());
    out.extend(root);
    if refs != 0 {
        out.push(refs);
    }
    let mut kinds = BTreeSet::new();
    let mut profile = None;
    for _ in 0..refs {
        let im = r.hash();
        let j = r.field();
        env::verify(Digest::from(im), j).unwrap();
        if j.starts_with(b"CPCARRY1") {
            assert_eq!(refs, 1);
            let mut q = Input(j);
            q.take(8);
            assert_eq!(q.hash(), policy);
            assert_eq!(q.u64(), cut.size);
            assert_eq!(q.u32(), cut.epoch);
            assert_eq!(q.hash(), cut.chain);
            q.done();
        } else {
            let (k, p) = transition::issuer(j, cut);
            assert!(kinds.insert(k) && profile.is_none_or(|x| x == p));
            profile = Some(p);
        }
        out.extend(im);
        out.extend(hash(j));
    }
    r.done();
    env::commit_slice(&out);
}
