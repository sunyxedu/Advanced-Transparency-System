//! Register just the shared public fields of every genuine BI/BG2 issuance, optionally extending a certified prefix.
#![no_main]
use risc0_zkvm::{guest::env, sha::Digest};
use std::io::Read;
#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use wire::{h, hash, Hash, Input};

#[derive(Clone, Copy)]
struct End {
    e: u64,
    n: u64,
    raw: Hash,
    map: Hash,
    vm: Hash,
    past: Hash,
    events: u64,
    journal: Hash,
    tape: Hash,
}

fn end(r: &mut Input, group: bool) -> End {
    let e = r.u64();
    if group {
        let map = r.hash();
        assert_eq!(r.byte(), b'C');
        let n = r.u64();
        let events = r.u64();
        assert_eq!(events, r.u64());
        End {
            e,
            n,
            map,
            events,
            raw: r.hash(),
            vm: r.hash(),
            journal: r.hash(),
            tape: r.hash(),
            past: r.hash(),
        }
    } else {
        End {
            e,
            n: r.u64(),
            raw: r.hash(),
            map: r.hash(),
            vm: r.hash(),
            past: r.hash(),
            events: 0,
            journal: [0; 32],
            tape: [0; 32],
        }
    }
}

#[derive(PartialEq)]
struct Profile {
    bits: u8,
    scope: Hash,
    original: Hash,
}
struct Issuer {
    image: Hash,
    profile: Profile,
    start: End,
    last: End,
}

fn issuer(r: &mut Input, group: bool) -> Issuer {
    let image = r.hash();
    let j = r.field();
    env::verify(Digest::from(image), j).unwrap();
    let mut s = Input(j);
    assert_eq!(s.take(8), if group { b"BGclaim2" } else { b"BIclaim1" });
    assert_eq!(s.byte(), 2);
    let profile = Profile {
        bits: s.byte(),
        scope: s.hash(),
        original: s.hash(),
    };
    assert!((1..64).contains(&profile.bits));
    let start = end(&mut s, group);
    let last = end(&mut s, group);
    s.done();
    assert!(
        start.e == 0
            && start.n == 0
            && start.raw == hash(b"")
            && start.past == hash(b"")
            && start.vm == hash(b"CPCHAIN0")
    );
    assert!(last.e > 0 && last.e <= last.n && last.e < 1u64 << profile.bits);
    Issuer {
        image,
        profile,
        start,
        last,
    }
}

#[derive(Default)]
struct Peaks(Vec<Hash>);
impl Peaks {
    fn read(r: &mut Input, n: u64) -> Self {
        Self((0..n.count_ones()).map(|_| r.hash()).collect())
    }
    fn root(&self) -> Hash {
        self.0
            .iter()
            .rev()
            .copied()
            .reduce(|r, l| h(&[1], &[&l, &r]))
            .unwrap_or_else(|| hash(b""))
    }
    fn add(&mut self, count: u64, mut value: Hash) {
        for _ in 0..count.trailing_ones() {
            value = h(&[1], &[&self.0.pop().unwrap(), &value]);
        }
        self.0.push(value);
    }
}

struct Row {
    n: u64,
    raw: Hash,
    bi: Hash,
    bg: Hash,
    vm: Hash,
    events: u64,
    journal: Hash,
    tape: Hash,
}
impl Row {
    fn read(r: &mut Input) -> Self {
        Self {
            n: r.u64(),
            raw: r.hash(),
            bi: r.hash(),
            bg: r.hash(),
            vm: r.hash(),
            events: r.u64(),
            journal: r.hash(),
            tape: r.hash(),
        }
    }
    fn from_pair(x: End, y: End) -> Self {
        assert!(x.e == y.e && x.n == y.n && x.raw == y.raw && x.vm == y.vm);
        Self {
            n: x.n,
            raw: x.raw,
            bi: x.map,
            bg: y.map,
            vm: x.vm,
            events: y.events,
            journal: y.journal,
            tape: y.tape,
        }
    }
    fn public(&self, e: u64) -> Hash {
        h(
            &[0],
            &[
                b"DYrow001",
                &e.to_be_bytes(),
                &self.n.to_be_bytes(),
                &self.raw,
                &self.bi,
                &self.bg,
            ],
        )
    }
    fn native(&self, scope: &Hash, e: u64) -> (Hash, Hash) {
        let i = e.to_be_bytes();
        let n = self.n.to_be_bytes();
        let events = self.events.to_be_bytes();
        (
            h(
                &[0],
                &[b"BIissue1", scope, &i, &n, &self.raw, &self.bi, &self.vm],
            ),
            h(
                &[0],
                &[
                    b"BRissue1",
                    scope,
                    &i,
                    &self.bg,
                    b"C",
                    &n,
                    &events,
                    &events,
                    &self.raw,
                    &self.vm,
                    &self.journal,
                    &self.tape,
                ],
            ),
        )
    }
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"DYinput1");
    let step = r.hash();
    let x = issuer(&mut r, false);
    let y = issuer(&mut r, true);
    assert!(x.profile == y.profile);
    let scope = x.profile.scope;
    let bind = h(
        b"DYtrust1",
        &[
            &x.image,
            &y.image,
            &[x.profile.bits],
            &scope,
            &x.profile.original,
        ],
    );
    let genesis = Row::from_pair(x.start, y.start);
    let terminal = Row::from_pair(x.last, y.last);
    let e = x.last.e;
    let (mut epoch, mut size, mut a, mut b, mut public) = match r.byte() {
        0 => {
            let mut z = Peaks::default();
            z.add(0, genesis.public(0));
            (0, 0, Peaks::default(), Peaks::default(), z)
        }
        1 => {
            let prior = r.take(184);
            env::verify(Digest::from(step), prior).unwrap();
            let mut q = Input(prior);
            assert_eq!(q.take(8), b"DYpair01");
            assert_eq!(q.hash(), step);
            assert_eq!(q.hash(), bind);
            let epoch = q.u64();
            let size = q.u64();
            q.hash();
            let old_public = q.hash();
            let old_pair = q.hash();
            q.done();
            assert!(0 < epoch && epoch < e && epoch <= size && size < terminal.n);
            let a = Peaks::read(&mut r, epoch);
            let b = Peaks::read(&mut r, epoch);
            let z = Peaks::read(&mut r, epoch + 1);
            assert_eq!(h(b"DYroots1", &[&a.root(), &b.root()]), old_pair);
            assert_eq!(z.root(), old_public);
            (epoch, size, a, b, z)
        }
        _ => panic!("incorrect prior mode"),
    };
    while epoch < e {
        let i = epoch + 1;
        let supplied;
        let row = if i == e {
            &terminal
        } else {
            supplied = Row::read(&mut r);
            &supplied
        };
        assert!(row.n > size && row.n <= terminal.n);
        let (u, v) = row.native(&scope, i);
        a.add(epoch, u);
        b.add(epoch, v);
        public.add(i, row.public(i));
        epoch = i;
        size = row.n;
    }
    r.done();
    assert_eq!(a.root(), x.last.past);
    assert_eq!(b.root(), y.last.past);
    let mut out = b"DYpair01".to_vec();
    out.extend(step);
    out.extend(bind);
    out.extend(e.to_be_bytes());
    out.extend(terminal.n.to_be_bytes());
    out.extend(terminal.raw);
    out.extend(public.root());
    out.extend(h(b"DYroots1", &[&x.last.past, &y.last.past]));
    env::commit_slice(&out);
}
