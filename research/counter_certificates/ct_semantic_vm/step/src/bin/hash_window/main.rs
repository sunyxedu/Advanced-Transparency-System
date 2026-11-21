#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use risc0_zkvm::guest::env;
use std::io::Read;
use wire::{h, hash, Hash, Input};

#[derive(Clone, PartialEq, Eq)]
struct Span {
    start: u64,
    stop: u64,
    before: Hash,
    after: Hash,
    cols: Hash,
    data: Hash,
}

impl Span {
    fn read(r: &mut Input<'_>) -> Self {
        let s = Self {
            start: r.u64(),
            stop: r.u64(),
            before: r.hash(),
            after: r.hash(),
            cols: r.hash(),
            data: r.hash(),
        };
        assert!(s.start <= s.stop);
        s
    }
    fn write(&self, out: &mut Vec<u8>) {
        out.extend(self.start.to_be_bytes());
        out.extend(self.stop.to_be_bytes());
        for d in [&self.before, &self.after, &self.cols, &self.data] {
            out.extend(d);
        }
    }
}

fn framed(tag: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut b = tag.to_vec();
    for f in fields {
        b.extend((f.len() as u64).to_be_bytes());
        b.extend(*f);
    }
    b
}

struct Params {
    scope: Hash,
    domain: Hash,
    level: u8,
    radix: usize,
    start: u64,
    wire: Vec<u8>,
}

impl Params {
    fn read(r: &mut Input<'_>) -> Self {
        let raw = r.take(53);
        let mut p = Input(raw);
        let s = p.hash();
        let l = p.byte();
        let b = p.u32() as usize;
        let _page = p.u64();
        let a = p.u64();
        assert!(
            b >= 2
                && b.is_power_of_two()
                && l > 0
                && b.ilog2() * u32::from(l) <= 63
                && a % (b as u64) == 0
        );
        Self {
            scope: s,
            domain: h(b"MEscope1", &[raw]),
            level: l,
            radix: b,
            start: a,
            wire: raw.to_vec(),
        }
    }
    fn cell(&self, digit: u32, pin: &[u8]) -> Hash {
        assert!(digit < self.radix as u32 && pin.len() == 40);
        if self.level == 1 {
            assert_eq!(&pin[..8], &[0; 8]);
        }
        let mut index = vec![self.level];
        index.extend(digit.to_be_bytes());
        let encoded = framed(b"HPV-cell1", &[&self.scope, &index, pin]);
        hash(&framed(b"HPV-leaf1", &[&encoded]))
    }
    fn join(&self, left: &Hash, right: &Hash) -> Hash {
        hash(&framed(b"HPV-pair1", &[&self.scope, left, right]))
    }
    fn claim(&self, kind: u8, spans: &[&Span], child: Option<Hash>) -> Vec<u8> {
        let mut b = b"MEclaim1".to_vec();
        b.push(kind);
        b.extend(&self.wire);
        if let Some(d) = child {
            b.extend(d);
        }
        for s in spans {
            s.write(&mut b);
        }
        b
    }
    fn table(&self, kind: u8, rows: &[Vec<u8>]) -> Hash {
        let tag = h(b"MEtype01", &[&self.domain, &[kind]]);
        let mut layer: Vec<Hash> = rows
            .iter()
            .map(|row| h(b"MEleaf01", &[&tag, row]))
            .collect();
        layer.resize(
            rows.len().max(1).next_power_of_two(),
            h(b"MEempty1", &[&tag]),
        );
        while layer.len() > 1 {
            layer = layer
                .chunks_exact(2)
                .map(|c| h(b"MEpair01", &[&c[0], &c[1]]))
                .collect();
        }
        h(
            b"MEroot01",
            &[&tag, &(rows.len() as u64).to_be_bytes(), &layer[0]],
        )
    }
}

fn lifetime(digit: u32, start: u64, stop: u64, value: &[u8]) -> Vec<u8> {
    let mut row = digit.to_be_bytes().to_vec();
    row.extend(start.to_be_bytes());
    row.extend(stop.to_be_bytes());
    row.extend(value);
    row
}

fn base(p: &Params, r: &mut Input<'_>) -> Span {
    assert_eq!(p.radix.checked_mul(40).unwrap(), r.0.len());
    let mut nodes = Vec::with_capacity(p.radix);
    let mut lives = Vec::with_capacity(p.radix);
    for d in 0..p.radix as u32 {
        let v = r.take(40);
        nodes.push(p.cell(d, v));
        lives.push(lifetime(d, p.start, 0, v));
    }
    while nodes.len() > 1 {
        nodes = nodes
            .chunks_exact(2)
            .map(|c| p.join(&c[0], &c[1]))
            .collect();
    }
    Span {
        start: p.start,
        stop: p.start,
        before: nodes[0],
        after: nodes[0],
        cols: p.table(b'R', &[]),
        data: p.table(b'D', &lives),
    }
}

fn micro(p: &Params, r: &mut Input<'_>) -> Span {
    let start = r.u64();
    let count = r.u32() as usize;
    let before = r.hash();
    let stop = start.checked_add(count as u64).unwrap();
    let height = p.radix.ilog2() as usize;
    assert!(
        p.start <= start && start < stop && stop <= p.start.checked_add(p.radix as u64).unwrap()
    );
    assert_eq!(count.checked_mul(84 + 32 * height).unwrap(), r.0.len());
    let mut cols = Vec::with_capacity(count);
    let mut changes = Vec::with_capacity(count);
    let mut root = before;
    for t in start + 1..=stop {
        let d = r.u32();
        let x = r.take(40);
        let y = r.take(40);
        let mut left = p.cell(d, x);
        let mut right = p.cell(d, y);
        let mut slot = d;
        for _ in 0..height {
            let s = r.hash();
            if slot & 1 == 0 {
                left = p.join(&left, &s);
                right = p.join(&right, &s);
            } else {
                left = p.join(&s, &left);
                right = p.join(&s, &right);
            }
            slot >>= 1;
        }
        assert_eq!(left, root);
        root = right;
        let mut col = t.to_be_bytes().to_vec();
        col.extend(root);
        cols.push(col);
        let mut edit = d.to_be_bytes().to_vec();
        edit.extend(t.to_be_bytes());
        edit.extend(y);
        changes.push(edit);
    }
    changes.sort_unstable();
    Span {
        start,
        stop,
        before,
        after: root,
        cols: p.table(b'R', &cols),
        data: p.table(b'U', &changes),
    }
}

fn rows(r: &mut Input<'_>, n: usize, width: usize) -> Vec<Vec<u8>> {
    let size = n.checked_mul(width).unwrap();
    r.take(size)
        .chunks_exact(width)
        .map(|v| v.to_vec())
        .collect()
}
fn u32at(v: &[u8]) -> u32 {
    u32::from_be_bytes(v[..4].try_into().unwrap())
}
fn u64at(v: &[u8]) -> u64 {
    u64::from_be_bytes(v[..8].try_into().unwrap())
}

fn merge(p: &Params, r: &mut Input<'_>) -> (Span, Span, Span) {
    let a = Span::read(r);
    let b = Span::read(r);
    assert!(
        p.start == a.start
            && a.stop == b.start
            && a.after == b.before
            && b.start < b.stop
            && b.stop - a.start <= p.radix as u64
    );
    let n = (a.stop - a.start) as usize;
    let m = (b.stop - b.start) as usize;
    let mut cols = rows(r, n, 40);
    let old = rows(r, p.radix.checked_add(n).unwrap(), 60);
    let extra = rows(r, m, 40);
    let delta = rows(r, m, 52);
    assert_eq!(p.table(b'R', &cols), a.cols);
    assert_eq!(p.table(b'D', &old), a.data);
    assert_eq!(p.table(b'R', &extra), b.cols);
    assert_eq!(p.table(b'U', &delta), b.data);
    cols.extend(extra);
    let mut out = Vec::with_capacity(old.len() + m);
    let (mut i, mut j) = (0, 0);
    for d in 0..p.radix as u32 {
        let begin = i;
        while i < old.len() && u32at(&old[i]) == d {
            i += 1;
        }
        assert!(begin < i && u64at(&old[begin][4..]) == a.start && u64at(&old[i - 1][12..]) == 0);
        for k in begin..i - 1 {
            let next = u64at(&old[k + 1][4..]);
            assert!(u64at(&old[k][12..]) == next && u64at(&old[k][4..]) < next);
            out.push(old[k].clone());
        }
        let mut born = u64at(&old[i - 1][4..]);
        let mut value = &old[i - 1][20..];
        while j < delta.len() && u32at(&delta[j]) == d {
            let time = u64at(&delta[j][4..]);
            assert!(b.start < time && time <= b.stop && born < time);
            out.push(lifetime(d, born, time, value));
            born = time;
            value = &delta[j][12..];
            j += 1;
        }
        out.push(lifetime(d, born, 0, value));
    }
    assert_eq!((i, j), (old.len(), delta.len()));
    let result = Span {
        start: a.start,
        stop: b.stop,
        before: a.before,
        after: b.after,
        cols: p.table(b'R', &cols),
        data: p.table(b'D', &out),
    };
    (a, b, result)
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut data = Vec::new();
    env::stdin().read_to_end(&mut data).unwrap();
    let mut r = Input(&data);
    assert_eq!(r.take(8), b"MEjob001");
    let kind = r.byte();
    let p = Params::read(&mut r);
    let claim = match kind {
        0 => p.claim(kind, &[&base(&p, &mut r)], None),
        1 => p.claim(kind, &[&micro(&p, &mut r)], None),
        2 => {
            let (a, b, c) = merge(&p, &mut r);
            p.claim(kind, &[&a, &b, &c], None)
        }
        3 => {
            let image = r.hash();
            let mut old = Span::read(&mut r);
            assert!(old.start == p.start && old.stop == p.start && old.before == old.after);
            env::verify(image, &p.claim(0, &[&old], None)[..]).unwrap();
            let n = r.u32() as usize;
            assert!(n > 0 && n <= p.radix && n.checked_mul(288) == Some(r.0.len()));
            for _ in 0..n {
                let delta = Span::read(&mut r);
                let new = Span::read(&mut r);
                assert!(
                    old.stop == delta.start
                        && delta.start < delta.stop
                        && delta.stop == new.stop
                        && new.stop - p.start <= p.radix as u64
                );
                assert!(
                    old.after == delta.before
                        && new.start == p.start
                        && new.before == old.before
                        && new.after == delta.after
                );
                env::verify(image, &p.claim(1, &[&delta], None)[..]).unwrap();
                env::verify(image, &p.claim(2, &[&old, &delta, &new], None)[..]).unwrap();
                old = new;
            }
            p.claim(kind, &[&old], Some(image))
        }
        _ => panic!("unknown page program"),
    };
    r.done();
    env::commit_slice(&claim);
}
