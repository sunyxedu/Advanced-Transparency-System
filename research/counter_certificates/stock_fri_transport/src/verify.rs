use crate::native::{suite, Suite};
use anyhow::{ensure, Result};
use bincode::Options;
use risc0_zkp::{
    core::{digest::Digest, hash::HashFn},
    field::baby_bear::{BabyBear, BabyBearElem as Fp, BabyBearExtElem as Ext},
};
use risc0_zkvm::{Receipt, VerifierContext};
use std::{collections::HashMap, rc::Rc, sync::Mutex};

thread_local! { static ORIGINAL:Suite = suite(); }

#[derive(Default)]
struct Learned {
    pairs: HashMap<(Digest, Digest), Digest>,
    rows: HashMap<Vec<u32>, Digest>,
    extended: HashMap<Vec<u32>, Digest>,
    queries: [usize; 3],
    executions: [usize; 3],
}

/// Stores only locally evaluated native hash calls. Never takes a precomputed answer from a sender.
pub struct LocalHash {
    memoize: bool,
    learned: Mutex<Learned>,
}

impl LocalHash {
    pub fn install(enabled: bool) -> (Suite, Rc<Self>) {
        let hash = Rc::new(Self {
            memoize: enabled,
            learned: Mutex::new(Learned::default()),
        });
        let mut s = suite();
        s.hashfn = hash.clone();
        (s, hash)
    }

    pub fn stats(&self) -> String {
        let c = self.learned.lock().unwrap();
        let cached_pair_bytes = c.pairs.len() * 96;
        let cached_row_bytes = c
            .rows
            .keys()
            .chain(c.extended.keys())
            .map(|r| 4 * r.len() + 32)
            .sum::<usize>();
        format!(
            "{} {} {} {} {} {} {} {}",
            c.queries[0],
            c.queries[1],
            c.queries[2],
            c.executions[0],
            c.executions[1],
            c.executions[2],
            cached_pair_bytes,
            cached_row_bytes
        )
    }

    fn row(&self, words: &[u32], ext: bool, compute: impl FnOnce() -> Box<Digest>) -> Box<Digest> {
        let mut c = self.learned.lock().unwrap();
        let kind = if ext { 2 } else { 1 };
        c.queries[kind] += 1;
        let known = if ext { &c.extended } else { &c.rows };
        if self.memoize {
            if let Some(v) = known.get(words) {
                return Box::new(*v);
            }
        }
        c.executions[kind] += 1;
        let value = compute();
        if self.memoize {
            (if ext { &mut c.extended } else { &mut c.rows }).insert(words.to_vec(), *value);
        }
        value
    }
}

impl HashFn<BabyBear> for LocalHash {
    fn hash_pair(&self, a: &Digest, b: &Digest) -> Box<Digest> {
        let mut c = self.learned.lock().unwrap();
        c.queries[0] += 1;
        if self.memoize {
            if let Some(value) = c.pairs.get(&(*a, *b)) {
                return Box::new(*value);
            }
        }
        c.executions[0] += 1;
        let value = ORIGINAL.with(|h| h.hashfn.hash_pair(a, b));
        if self.memoize {
            c.pairs.insert((*a, *b), *value);
        }
        value
    }
    fn hash_elem_slice(&self, row: &[Fp]) -> Box<Digest> {
        self.row(bytemuck::cast_slice(row), false, || {
            ORIGINAL.with(|h| h.hashfn.hash_elem_slice(row))
        })
    }
    fn hash_ext_elem_slice(&self, row: &[Ext]) -> Box<Digest> {
        self.row(bytemuck::cast_slice(row), true, || {
            ORIGINAL.with(|h| h.hashfn.hash_ext_elem_slice(row))
        })
    }
    fn is_digest_valid(&self, d: &Digest) -> bool {
        ORIGINAL.with(|h| h.hashfn.is_digest_valid(d))
    }
}

pub fn journal(raw: &[u8], image: &str, suite: Suite) -> Result<Vec<u8>> {
    ensure!(image.len() == 64, "invalid enrolled source image");
    let id: [u8; 32] = hex::decode(image)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid image ID"))?;
    let value: Receipt = bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .with_limit(raw.len() as u64)
        .reject_trailing_bytes()
        .deserialize(raw)?;
    let mut context = VerifierContext::default();
    context.suites.insert("poseidon2".into(), suite);
    value.verify_with_context(&context, Digest::from(id))?;
    Ok(value.journal.bytes)
}
