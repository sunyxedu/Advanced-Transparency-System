//! Replays the public Poseidon2 transcript solely to expose its terminal squeezing state.
use crate::native::{extensions, field, Proof, Suite};
use anyhow::{ensure, Result};
use risc0_circuit_recursion::CircuitImpl;
use risc0_zkp::{
    adapter::{CircuitInfo, PROOF_SYSTEM_INFO},
    core::{
        digest::Digest,
        hash::poseidon2::{poseidon2_mix, CELLS, CELLS_RATE},
    },
    field::{baby_bear::BabyBearElem as Fp, Elem},
    QUERIES,
};

pub const SIZE: usize = CELLS;

struct Coins {
    state: [Fp; CELLS],
    at: usize,
}

impl Coins {
    fn mix(&mut self, d: &Digest) {
        if self.at != 0 {
            poseidon2_mix(&mut self.state);
            self.at = 0;
        }
        for (x, &w) in self.state.iter_mut().zip(d.as_words()) {
            *x += Fp::new_raw(w);
        }
        poseidon2_mix(&mut self.state);
    }
    fn one(&mut self) -> Fp {
        if self.at == CELLS_RATE {
            poseidon2_mix(&mut self.state);
            self.at = 0;
        }
        let v = self.state[self.at];
        self.at += 1;
        v
    }
    fn consume(&mut self, n: usize) {
        for _ in 0..n {
            self.one();
        }
    }
}

pub fn state(p: &Proof, suite: &Suite) -> Result<Vec<u32>> {
    let h = &suite.hashfn;
    let mut c = Coins {
        state: [Fp::ZERO; CELLS],
        at: 0,
    };
    for info in [PROOF_SYSTEM_INFO, CircuitImpl::CIRCUIT_INFO] {
        c.mix(&h.hash_elem_slice(&info.encode()));
    }
    c.mix(&h.hash_elem_slice(&field(&p.globals)?));
    for id in crate::native::BASE_ORDER {
        c.mix(p.tables[id].root());
        match id {
            2 => c.consume(CircuitImpl::MIX_SIZE),
            0 | 3 => c.consume(4),
            _ => {}
        }
    }
    c.mix(&h.hash_ext_elem_slice(&extensions(&p.taps)?));
    c.consume(4);
    for t in &p.tables[4..] {
        c.mix(t.root());
        c.consume(4);
    }
    c.mix(&h.hash_elem_slice(&field(&p.final_poly)?));
    ensure!(c.at == 0, "wrong post-commit sponge phase");
    Ok(c.state.iter().map(|x| x.as_u32_montgomery()).collect())
}

pub fn order(words: &[u32], domain: usize) -> Result<Vec<usize>> {
    let cells: [Fp; CELLS] = field(words)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("wrong squeezing state extent"))?;
    let mut c = Coins {
        state: cells,
        at: 0,
    };
    let mut indices = Vec::with_capacity(QUERIES);
    for _ in 0..QUERIES {
        let mut v = c.one().as_u32();
        for _ in 0..3 {
            let next = c.one().as_u32();
            if v == 0 {
                v = next;
            }
        }
        indices.push(v as usize & (domain - 1));
    }
    Ok(indices)
}
