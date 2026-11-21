#![no_main]

#[allow(dead_code)]
#[path = "../monotone_graph/wire.rs"]
mod wire;
use risc0_zkvm::guest::env;
use std::io::Read;
use wire::{h, Hash, Input};

fn join(left: &Hash, right: &Hash) -> Hash {
    h(b"MG-join1", &[left, right])
}

fn table(domain: &Hash, kind: u8, rows: &[Vec<u8>]) -> Hash {
    let tag = h(b"MEtype01", &[domain, &[kind]]);
    let mut layer: Vec<_> = rows.iter().map(|v| h(b"MEleaf01", &[&tag, v])).collect();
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

fn lifetime(digit: u32, start: u64, stop: u64, value: &Hash) -> Vec<u8> {
    let mut row = digit.to_be_bytes().to_vec();
    row.extend(start.to_be_bytes());
    row.extend(stop.to_be_bytes());
    row.extend(0u64.to_be_bytes());
    row.extend(value);
    row
}

risc0_zkvm::guest::entry!(main);
fn main() {
    let mut bytes = Vec::new();
    env::stdin().read_to_end(&mut bytes).unwrap();
    let mut r = Input(&bytes);
    assert_eq!(r.take(8), b"GCinput1");
    let scope = r.hash();
    let width = r.u32() as usize;
    let start = r.u64();
    assert!(width >= 2 && width.is_power_of_two() && width <= r.0.len() / 32);
    let domain = h(
        b"HCpage01",
        &[&scope, &[1], &0u64.to_be_bytes(), &start.to_be_bytes()],
    );
    let mut nodes = vec![[0u8; 32]; 2 * width];
    for leaf in &mut nodes[width..] {
        *leaf = r.hash();
    }
    for i in (1..width).rev() {
        nodes[i] = join(&nodes[2 * i], &nodes[2 * i + 1]);
    }
    let first = nodes[1];
    let mut born = vec![start; width];
    let mut histories = vec![Vec::new(); width];
    let mut cols = Vec::new();
    let mut time = start;
    let mut total = 0usize;
    let n = r.u32();
    assert!(n > 0 && (n as usize) <= 2 * width);
    for _ in 0..n {
        let next = r.u64();
        let q = r.u32();
        assert!(next > time && q > 0 && (q as usize) <= width && u64::from(q) <= next - time);
        total = total.checked_add(q as usize).unwrap();
        assert!(total <= 2 * width);
        let top = 1usize << q.ilog2();
        let previous = nodes[1];
        let mut last = None;
        for _ in 0..q {
            let d = r.u32() as usize;
            assert!(d < width && last.is_none_or(|j| j < d));
            let mut pos = width + d;
            histories[d].push(lifetime(d as u32, born[d], next, &nodes[pos]));
            born[d] = next;
            nodes[pos] = r.hash();
            while pos >= 2 * top {
                pos /= 2;
                nodes[pos] = join(&nodes[2 * pos], &nodes[2 * pos + 1]);
            }
            last = Some(d);
        }
        for i in (1..top).rev() {
            nodes[i] = join(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        let mut col = time.to_be_bytes().to_vec();
        col.extend(next.to_be_bytes());
        col.extend(q.to_be_bytes());
        col.extend(previous);
        col.extend(nodes[1]);
        cols.push(col);
        time = next;
    }
    r.done();
    let mut rows = Vec::with_capacity(width + total);
    for (d, mut history) in histories.into_iter().enumerate() {
        rows.append(&mut history);
        rows.push(lifetime(d as u32, born[d], 0, &nodes[width + d]));
    }
    let mut claim = b"GCclaim1".to_vec();
    claim.extend(scope);
    claim.extend((width as u32).to_be_bytes());
    claim.extend(start.to_be_bytes());
    claim.extend(time.to_be_bytes());
    claim.extend(first);
    claim.extend(nodes[1]);
    claim.extend(n.to_be_bytes());
    claim.extend(u32::try_from(total).unwrap().to_be_bytes());
    claim.extend(table(&domain, b'R', &cols));
    claim.extend(table(&domain, b'D', &rows));
    env::commit_slice(&claim);
}
