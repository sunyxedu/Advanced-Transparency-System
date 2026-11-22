//! Bind append-only source cutoffs without materializing either canonical frontier at publication.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, hash, Hash, Input};

fn link(domain: u8, height: u32, value: &Hash, tail: &Hash) -> Hash {
    h(b"SPnode01", &[&[domain, height as u8], value, tail])
}

struct Stack {
    domain: u8,
    root: Hash,
    local: Vec<(Hash, Hash)>,
}

impl Stack {
    fn new(domain: u8, root: Hash, empty: bool) -> Self {
        if empty {
            assert_eq!(root, h(b"SPempty1", &[&[domain]]));
        }
        Self {
            domain,
            root,
            local: Vec::new(),
        }
    }
    fn add(&mut self, size: u64, mut height: u32, mut value: Hash, r: &mut Input) {
        while (size >> height) & 1 == 1 {
            let (left, tail) = self.local.pop().unwrap_or_else(|| {
                let a = r.hash();
                let b = r.hash();
                assert_eq!(self.root, link(self.domain, height, &a, &b));
                (a, b)
            });
            value = h(&[1], &[&left, &value]);
            self.root = tail;
            height += 1;
            assert!(height < 64);
        }
        self.local.push((value, self.root));
        self.root = link(self.domain, height, &value, &self.root);
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"SPinput1");
    let image = r.hash();
    let policy = r.hash();
    let start = r.0;
    let mut epoch = r.u32();
    let mut size = r.u64();
    let mut chain = r.hash();
    let mut raw = Stack::new(0, r.hash(), size == 0);
    let mut catalogue = Stack::new(1, r.hash(), epoch == 0);
    let old = &start[..start.len() - r.0.len()];
    assert!((epoch == 0) == (size == 0));
    if epoch == 0 {
        assert_eq!(chain, hash(b"CPCHAIN0"));
    }
    let count = r.u32();
    assert!(count > 0 && epoch.checked_add(count).is_some());
    for _ in 0..count {
        let n = r.u32();
        let groups = r.u32();
        let names = r.hash();
        if groups == 0 {
            assert_eq!(names, h(b"CPGRPS01", &[&0u32.to_be_bytes()]));
        }
        assert!((1..=1 << 20).contains(&n));
        let base = size;
        let end = base.checked_add(u64::from(n)).unwrap();
        let mut cells = Vec::new();
        while size < end {
            let level = (end - size).ilog2().min(size.trailing_zeros());
            let digest = r.hash();
            cells.extend(digest);
            raw.add(size, level, digest, &mut r);
            size += 1u64 << level;
        }
        let forest = h(
            b"CPRAWS01",
            &[&((cells.len() / 32) as u32).to_be_bytes(), &cells],
        );
        chain = h(
            b"CPCHAIN1",
            &[
                &chain,
                b"CPSRC001",
                &policy,
                &base.to_be_bytes(),
                &u64::from(n).to_be_bytes(),
                &groups.to_be_bytes(),
                &forest,
                &names,
            ],
        );
        let event = h(
            &[0],
            &[
                b"SPview01",
                &(epoch + 1).to_be_bytes(),
                &size.to_be_bytes(),
                &raw.root,
                &chain,
            ],
        );
        catalogue.add(u64::from(epoch), 0, event, &mut r);
        epoch += 1;
    }
    r.done();
    let mut journal = b"CPCARRY1".to_vec();
    journal.extend(policy);
    journal.extend(size.to_be_bytes());
    journal.extend(epoch.to_be_bytes());
    journal.extend(chain);
    env::verify(Digest::from(image), &journal[..]).unwrap();
    let mut claim = b"SPclaim1".to_vec();
    claim.extend(image);
    claim.extend(policy);
    claim.extend(old);
    claim.extend(epoch.to_be_bytes());
    claim.extend(size.to_be_bytes());
    claim.extend(chain);
    claim.extend(raw.root);
    claim.extend(catalogue.root);
    env::commit_slice(&claim);
}
