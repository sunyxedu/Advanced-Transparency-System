use risc0_zkp::{
    core::hash::poseidon2::{poseidon2_mix, unpadded_hash, CELLS},
    field::{baby_bear::BabyBearElem, Elem},
};
use risc0_zkvm::sha::Digest;

pub(super) const WIDTH: u32 = 1 << 22;

pub(super) fn canonical(d: &Digest) -> bool {
    d.as_words().iter().all(|&x| x < 2_013_265_921)
}

pub(super) fn pair(left: Digest, right: Digest) -> Digest {
    let mut cells = [BabyBearElem::ZERO; CELLS];
    for (i, (&a, &b)) in left.as_words().iter().zip(right.as_words()).enumerate() {
        cells[i] = BabyBearElem::new(b);
        cells[8 + i] = BabyBearElem::new(a);
    }
    poseidon2_mix(&mut cells);
    Digest::new(std::array::from_fn(|i| cells[i].as_u32()))
}

pub(super) fn poison_levels() -> Vec<Digest> {
    let mut impossible = [BabyBearElem::ZERO; 512];
    impossible[511] = BabyBearElem::new(65536);
    let z = Digest::new(unpadded_hash(impossible.iter()).map(|v| v.as_u32()));
    let mut out = vec![z];
    for _ in 0..WIDTH.ilog2() {
        let last = *out.last().unwrap();
        out.push(pair(last, last));
    }
    out
}
