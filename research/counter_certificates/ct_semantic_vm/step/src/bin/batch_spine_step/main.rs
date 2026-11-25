#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
mod index {
    pub use crate::wire::{hash, Hash};
}
#[allow(dead_code)]
#[path = "../../../../checkpoint_hash.rs"]
mod native;
mod origin {
    include!("../backward_radix_source/origin.rs");
    impl Origin<'_> {
        pub fn resume(&mut self, n: u64, chain: Hash, peaks: Vec<(u32, Hash)>) {
            assert!(n <= self.end);
            self.base = n;
            self.chain = chain;
            self.peaks = peaks;
        }
    }
}
mod numeric;
mod semantic;
use wire::{h, hash, Hash, Input};

struct Peaks {
    tag: &'static [u8],
    v: Vec<(u32, Hash)>,
}
impl Peaks {
    fn open(r: &mut Input, n: u64, expected: Hash, tag: &'static [u8]) -> Self {
        let v = (0..64)
            .rev()
            .filter(|b| n >> b & 1 != 0)
            .map(|b| (b, r.hash()))
            .collect();
        let peaks = Self { tag, v };
        assert_eq!(peaks.root(), expected);
        peaks
    }
    fn root(&self) -> Hash {
        self.v
            .iter()
            .rev()
            .map(|t| t.1)
            .reduce(|r, l| h(self.tag, &[&l, &r]))
            .unwrap_or_else(|| hash(&[]))
    }
    fn push(&mut self, mut value: Hash) {
        let mut z = 0;
        while self.v.last().is_some_and(|x| x.0 == z) {
            value = h(self.tag, &[&self.v.pop().unwrap().1, &value]);
            z += 1;
        }
        assert!(self.v.last().is_none_or(|x| x.0 > z));
        self.v.push((z, value));
    }
}
risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"SpStepIn");
    let step = r.hash();
    let full = r.hash();
    let kind = r.byte();
    assert!(kind <= 1);
    let prev = r.field();
    let mut old = Input(prev);
    env::verify(Digest::from(if kind == 0 { full } else { step }), prev).unwrap();
    if kind == 0 {
        assert_eq!(old.take(8), b"SpSrc001");
    } else {
        assert_eq!(old.take(8), b"SpStep01");
        assert_eq!((old.hash(), old.hash()), (step, full));
    }
    let image = old.hash();
    let policy = old.hash();
    let origin = old.hash();
    let before = u32::try_from(old.u64()).unwrap();
    let n = old.u64();
    let old_raw = old.hash();
    let chain = old.hash();
    let mut slots = old.u64();
    assert!(slots > 0);
    assert_eq!(old.u64(), 1);
    let mut token = old.hash();
    let hist = old.hash();
    old.done();
    assert_eq!(
        origin,
        h(
            b"CPCARRY1",
            &[&policy, &n.to_be_bytes(), &before.to_be_bytes(), &chain]
        )
    );
    let raw_peaks = Peaks::open(&mut r, n, old_raw, &[1]);
    let mut issues = Peaks::open(&mut r, u64::from(before) + 1, hist, b"SpIss001");
    let mut source = origin::Origin::begin(&mut r);
    assert!(source.epochs > before && source.image == image && source.policy == policy);
    source.resume(n, chain, raw_peaks.v);
    let mut raw = old_raw;
    for e in before + 1..=source.epochs {
        let frame = source.frame(&mut r);
        let changes = semantic::changes(&mut r, slots, &source.names, &frame.mapped);
        (slots, token) = numeric::apply(&mut r, slots, token, u64::from(e), &changes);
        raw = frame.root;
        issues.push(h(
            b"SpCut001",
            &[
                &u64::from(e).to_be_bytes(),
                &source.base.to_be_bytes(),
                &slots.to_be_bytes(),
                &1u64.to_be_bytes(),
                &raw,
                &source.chain,
                &token,
            ],
        ));
    }
    r.done();
    source.finish();
    let mut answer = b"SpStep01".to_vec();
    for word in [step, full, image, policy, source.journal_hash] {
        answer.extend(word);
    }
    answer.extend(u64::from(source.epochs).to_be_bytes());
    answer.extend(source.end.to_be_bytes());
    answer.extend(raw);
    answer.extend(source.chain);
    answer.extend(slots.to_be_bytes());
    answer.extend(1u64.to_be_bytes());
    answer.extend(token);
    answer.extend(issues.root());
    env::commit_slice(&answer);
}
