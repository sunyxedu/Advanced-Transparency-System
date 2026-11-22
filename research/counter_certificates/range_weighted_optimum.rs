//! Knuth-Yao interval optimization for the two oriented marginals of nonempty sorted windows.
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut raw = Vec::new();
    io::stdin().read_to_end(&mut raw)?;
    assert_eq!(&raw[..8], b"RWcost01");
    let n = u32::from_be_bytes(raw[8..12].try_into().unwrap()) as usize;
    assert!(n > 0 && raw.len() == 12 + 16 * n);
    let mut first = vec![0u64];
    let mut last = vec![0u64];
    for row in raw[12..].chunks_exact(16) {
        let a = u64::from_be_bytes(row[..8].try_into().unwrap());
        let b = u64::from_be_bytes(row[8..].try_into().unwrap());
        first.push(first.last().unwrap().checked_add(a).unwrap());
        last.push(last.last().unwrap().checked_add(b).unwrap());
        assert!(first.last() >= last.last());
    }
    assert_eq!(first[n], last[n]);
    n.checked_mul(n.checked_add(1).unwrap()).unwrap();
    first[n].checked_mul(n as u64).unwrap();
    let mut offset = vec![0usize; n + 2];
    for len in 1..=n {
        offset[len + 1] = offset[len].checked_add(n - len + 1).unwrap();
    }
    let mut cost = vec![0u64; offset[n + 1]];
    let mut opt = vec![0u32; offset[n + 1]];
    for i in 0..n {
        opt[i] = (i + 1) as u32;
    }
    for len in 2..=n {
        for i in 0..=n - len {
            let j = i + len;
            let lo = (opt[offset[len - 1] + i] as usize).max(i + 1);
            let hi = (opt[offset[len - 1] + i + 1] as usize).min(j - 1);
            assert!(lo <= hi);
            let mut best = u64::MAX;
            let mut choice = lo;
            for k in lo..=hi {
                let price = cost[offset[k - i] + i] + cost[offset[j - k] + k];
                if price <= best {
                    best = price;
                    choice = k;
                }
            }
            let id = offset[len] + i;
            cost[id] = best + (first[j] - last[i]);
            opt[id] = choice as u32;
        }
    }
    let selected_mass: u64 = (0..n).map(|i| first[i + 1] - last[i]).sum();
    let hidden = cost[offset[n]] - (selected_mass - first[n]);
    let mut out = io::BufWriter::new(io::stdout().lock());
    out.write_all(b"RWtree01")?;
    out.write_all(&hidden.to_be_bytes())?;
    let mut todo = vec![(0, n)];
    while let Some((i, j)) = todo.pop() {
        if j > i + 1 {
            let k = opt[offset[j - i] + i] as usize;
            out.write_all(&(k as u32).to_be_bytes())?;
            todo.push((k, j));
            todo.push((i, k));
        }
    }
    out.flush()
}
