//! Toy-scale model of the WITHDRAWN v3 range-query relations (research/foldlog/t2/DESIGN.md,
//! LEMMAS.md). v3 is unsound: see research/foldlog/t2/DESIGN_V4.md section 0 and the test
//! `v3_padded_equation_admits_cross_class_move` below, which reproduces one of its three
//! defects. The other tests only show that v3 rejects the four manipulations it was built to
//! reject. Nothing here is wired into any command. Toy parameters (2 limbs of 4 bits, 8 slots),
//! integer arithmetic.
#![allow(dead_code)]

pub const N_SLOTS: usize = 8;
pub const NLIMB: usize = 2;
pub const BASE: u32 = 16;
pub const SENT: u32 = BASE - 1;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cell {
    pub addr: u32,
    pub tag: u64,
    pub value: u64,
    pub serial: u64,
    pub epoch: u64,
    pub limbs: [u32; NLIMB],
}

impl Cell {
    pub fn full(&self) -> Vec<u64> {
        let mut v = vec![self.addr as u64, self.tag, self.value, self.serial, self.epoch];
        v.extend(self.limbs.iter().map(|&x| x as u64));
        v
    }
    /// padded projection used on the T1 side of the padded multiset equation
    pub fn pad(&self) -> Vec<u64> {
        let mut v = vec![self.addr as u64, self.tag, self.value, self.serial, self.epoch];
        v.extend(std::iter::repeat(0u64).take(NLIMB));
        v
    }
}

pub fn encode_label(b: &[u8]) -> Option<[u32; NLIMB]> {
    if b.is_empty() || b.len() > NLIMB || b.iter().any(|&x| x == 0 || x >= BASE as u8) {
        return None;
    }
    let mut l = [0u32; NLIMB];
    for (i, &x) in b.iter().enumerate() { l[i] = x as u32; }
    Some(l)
}

pub fn tag_of(b: &[u8]) -> u64 {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update([b'L']);
    h.update(b);
    let d = h.finalize();
    u64::from_le_bytes(d[..8].try_into().unwrap())
}

#[derive(Clone, Debug, Default)]
pub struct Layer {
    pub t1: Vec<Cell>,
    pub t2: Vec<Cell>,
    pub m: usize,
    // slot columns
    pub occ: Vec<u32>,
    pub occ_sum: Vec<u32>,
    pub occ_f: Vec<u32>,
    pub sf: Vec<u32>,
    pub s_occ: Vec<u32>,
    pub wrap: Vec<u32>,
    pub limbs: Vec<[u32; NLIMB]>,
    pub n_j: Vec<[u32; NLIMB]>,
    pub eq: Vec<[u32; NLIMB]>,
    pub p: Vec<[u32; NLIMB + 1]>,
    pub first: Vec<[u32; NLIMB]>,
    pub d: Vec<[i64; NLIMB]>,
    pub d_lo: Vec<[u32; NLIMB]>,
    pub d_hi: Vec<[u32; NLIMB]>,
}

impl Layer {
    pub fn build(cells: Vec<Cell>) -> Layer {
        let mut t2 = cells.clone();
        t2.sort_by(|a, b| a.limbs.cmp(&b.limbs));
        Layer::build_with_order(cells, t2)
    }

    /// build with an explicit T2 placement order (attack tests use a wrong order).
    pub fn build_with_order(t1: Vec<Cell>, t2: Vec<Cell>) -> Layer {
        let mut l = Layer { t1, t2, ..Default::default() };
        l.m = l.t2.len();
        assert!(l.m <= N_SLOTS);
        let n = N_SLOTS;
        l.occ = (0..n).map(|r| if r < l.m { 1 } else { 0 }).collect();
        l.limbs = (0..n)
            .map(|r| if r < l.m { l.t2[r].limbs } else { [SENT; NLIMB] })
            .collect();
        l.occ_sum = (0..n).map(|r| l.occ[..=r].iter().sum()).collect();
        l.wrap = (0..n).map(|r| if r == n - 1 { 1 } else { 0 }).collect();
        l.s_occ = (0..n).map(|r| l.occ[(r + 1) % n]).collect();
        let s_osum: Vec<u32> = (0..n).map(|r| l.occ_sum[(r + 1) % n]).collect();
        l.occ_f = (0..n).map(|r| l.s_occ[r] * (1 - l.wrap[r])).collect();
        l.sf = (0..n)
            .map(|r| s_osum[r] + l.wrap[r] * ((l.occ_sum[r] + l.s_occ[r]) - s_osum[r]))
            .collect();
        let s_l: Vec<[u32; NLIMB]> = (0..n).map(|r| l.limbs[(r + 1) % n]).collect();
        l.n_j = (0..n)
            .map(|r| {
                let mut x = [0u32; NLIMB];
                for j in 0..NLIMB { x[j] = s_l[r][j] + l.wrap[r] * (SENT - s_l[r][j]); }
                x
            })
            .collect();
        l.eq = (0..n)
            .map(|r| {
                let mut x = [0u32; NLIMB];
                for j in 0..NLIMB { x[j] = if l.limbs[r][j] == l.n_j[r][j] { 1 } else { 0 }; }
                x
            })
            .collect();
        l.p = (0..n)
            .map(|r| {
                let mut x = [0u32; NLIMB + 1];
                x[0] = 1;
                for j in 0..NLIMB { x[j + 1] = x[j] * l.eq[r][j]; }
                x
            })
            .collect();
        l.first = (0..n)
            .map(|r| {
                let mut x = [0u32; NLIMB];
                for j in 0..NLIMB { x[j] = l.p[r][j] * (1 - l.eq[r][j]); }
                x
            })
            .collect();
        l.d = (0..n)
            .map(|r| {
                let mut x = [0i64; NLIMB];
                for j in 0..NLIMB {
                    x[j] = l.first[r][j] as i64 * (l.n_j[r][j] as i64 - l.limbs[r][j] as i64 - 1);
                }
                x
            })
            .collect();
        l.d_lo = (0..n).map(|r| { let mut x = [0u32; NLIMB]; for j in 0..NLIMB { x[j] = (l.d[r][j].rem_euclid(16)) as u32; } x }).collect();
        l.d_hi = (0..n).map(|r| { let mut x = [0u32; NLIMB]; for j in 0..NLIMB { x[j] = (l.d[r][j].div_euclid(16)) as u32; } x }).collect();
        l
    }

    /// Evaluate every L2 constraint family; returns the list of violated constraints.
    pub fn violations(&self) -> Vec<String> {
        let mut v = Vec::new();
        let n = N_SLOTS;
        for r in 0..n {
            if self.occ_f[r] * (1 - self.occ[r]) != 0 { v.push(format!("monotone r={r}")); }
            if self.sf[r] as i64 - self.occ_sum[r] as i64 - self.s_occ[r] as i64 != 0 {
                v.push(format!("recur r={r}"));
            }
            if self.p[r][0] != 1 { v.push(format!("p0 r={r}")); }
            let fs: u32 = self.first[r].iter().sum();
            if fs != 1 - self.p[r][NLIMB] { v.push(format!("firstsum r={r}")); }
            for j in 0..NLIMB {
                if (1 - self.occ[r]) * (self.limbs[r][j] - SENT) != 0 { v.push(format!("sentinel r={r} j={j}")); }
                if self.eq[r][j] * (self.limbs[r][j] - self.n_j[r][j]) != 0 { v.push(format!("eq r={r} j={j}")); }
                if self.first[r][j] != self.p[r][j] * (1 - self.eq[r][j]) { v.push(format!("first r={r} j={j}")); }
                if self.d_lo[r][j] >= 16 || self.d_hi[r][j] >= 16 { v.push(format!("range r={r} j={j}")); }
                if self.d[r][j] != self.d_lo[r][j] as i64 + 16 * self.d_hi[r][j] as i64 {
                    v.push(format!("decomp r={r} j={j}"));
                }
            }
        }
        if self.occ_sum[0] != self.occ[0] { v.push("z0".into()); }
        if self.occ_sum[n - 1] as usize != self.m { v.push("endr M".into()); }
        if self.wrap[n - 1] != 1 || self.wrap[..n - 1].iter().any(|&w| w != 0) { v.push("wrap".into()); }
        v
    }
}

/// Padded multiset equation: T2_out + pad(T1_out) == T2_in + pad(T1_in) + X_full + pad(X_shared).
pub fn equation_check(t1_in: &[Cell], t2_in: &[Cell], t1_out: &[Cell], t2_out: &[Cell], x: &[Cell]) -> bool {
    let mut lhs: Vec<Vec<u64>> = t2_out.iter().map(|c| c.full()).collect();
    lhs.extend(t1_out.iter().map(|c| c.pad()));
    let mut rhs: Vec<Vec<u64>> = t2_in.iter().map(|c| c.full()).collect();
    rhs.extend(t1_in.iter().map(|c| c.pad()));
    rhs.extend(x.iter().map(|c| c.full()));
    rhs.extend(x.iter().map(|c| c.pad()));
    lhs.sort();
    rhs.sort();
    lhs == rhs
}

/// Reader: per-layer boundary search + enumeration; returns rows whose key lies in [lo, hi],
/// applying the per-row canonical + hash-join checks (returns Err on check failure).
pub fn reader(layer: &Layer, lo: &[u32; NLIMB], hi: &[u32; NLIMB]) -> Result<Vec<Cell>, String> {
    if layer.m == 0 { return Ok(Vec::new()); }
    let keys: Vec<[u32; NLIMB]> = layer.t2.iter().map(|c| c.limbs).collect();
    let r1 = keys.partition_point(|k| k < lo);
    let r2 = keys.partition_point(|k| k <= hi);
    if r1 >= r2 { return Ok(Vec::new()); }
    let mut rows = Vec::new();
    for r in r1..r2 {
        let c = &layer.t2[r];
        // canonical form: no interior 0 after the first 0
        let mut zero_seen = false;
        for &j in &c.limbs {
            if j == 0 { zero_seen = true; } else if zero_seen { return Err("non-canonical".into()); }
            if j >= BASE { return Err("limb range".into()); }
        }
        // full-hash join: recompute the tag from the limb bytes
        let bytes: Vec<u8> = c.limbs.iter().filter(|&&j| j != 0).map(|&j| j as u8).collect();
        if tag_of(&bytes) != c.tag { return Err("hash join".into()); }
        rows.push(c.clone());
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn honest_cells(seed: u64) -> Vec<Cell> {
        let mut s = seed;
        let mut next = || { s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); s };
        let mut seen = HashSet::new();
        let mut cells = Vec::new();
        while cells.len() < N_SLOTS - 2 {
            let len = 1 + (next() % NLIMB as u64) as usize;
            let bytes: Vec<u8> = (0..len).map(|_| 1 + (next() % (BASE as u64 - 1)) as u8).collect();
            if !seen.insert(bytes.clone()) { continue; }
            cells.push(Cell {
                addr: (next() % 64) as u32,
                tag: tag_of(&bytes),
                value: next() % 100,
                serial: cells.len() as u64,
                epoch: 1,
                limbs: encode_label(&bytes).unwrap(),
            });
        }
        cells
    }

    #[test]
    fn honest_run_zero_violations_and_completeness() {
        let cells = honest_cells(7);
        let l = Layer::build(cells.clone());
        assert!(l.violations().is_empty(), "violations: {:?}", l.violations());
        assert!(equation_check(&[], &[], &l.t1, &l.t2, &cells));
        let keys: Vec<[u32; NLIMB]> = { let mut k: Vec<_> = cells.iter().map(|c| c.limbs).collect(); k.sort(); k };
        for i in 0..keys.len() {
            for j in i..keys.len() {
                let got = reader(&l, &keys[i], &keys[j]).unwrap();
                let want: Vec<Cell> = l.t2.iter().filter(|c| c.limbs >= keys[i] && c.limbs <= keys[j]).cloned().collect();
                let (mut a, mut b) = (got.iter().map(|c| c.full()).collect::<Vec<_>>(), want.iter().map(|c| c.full()).collect::<Vec<_>>());
                a.sort(); b.sort();
                assert_eq!(a, b, "completeness on range {i}..{j}");
            }
        }
    }

    #[test]
    fn attack_rewrite_limb_break_equation() {
        let cells = honest_cells(11);
        let l = Layer::build(cells.clone());
        // a merge preserves the shared tuples: T1_in = T1_out; the attack rewrites one T2 row's limbs
        let mut forged_t2 = l.t2.clone();
        forged_t2[0].limbs[0] = (forged_t2[0].limbs[0] % (BASE - 1)) + 1;
        let caught = !equation_check(&l.t1, &l.t2, &l.t1, &forged_t2, &[]);
        assert!(caught, "rewritten carried limbs must break the padded equation against the honest input side");
        // and the honest merge passes
        assert!(equation_check(&l.t1, &l.t2, &l.t1, &l.t2, &[]));
    }

    #[test]
    fn attack_unsorted_placement_trips_constraints() {
        let cells = honest_cells(13);
        let l = Layer::build(cells.clone());
        let mut shuffled = l.t2.clone();
        shuffled.reverse();
        if shuffled.windows(2).any(|w| w[0].limbs > w[1].limbs) {
            let lb = Layer::build_with_order(cells, shuffled);
            assert!(!lb.violations().is_empty(), "reversed placement must violate the order gadget");
        }
    }

    /// Documents a defect of the v3 relation (t2/DESIGN_V4.md section 0): the single padded
    /// equation accepts a transition that deletes a cell from T1 and adds a zero-limb copy to T2.
    #[test]
    fn v3_padded_equation_admits_cross_class_move() {
        let cells = honest_cells(23);
        let l = Layer::build(cells);
        let c = l.t1[0].clone();
        let z = Cell { limbs: [0; NLIMB], ..c };
        let t1_del: Vec<Cell> = l.t1[1..].to_vec();
        let mut t2_plus = l.t2.clone();
        t2_plus.push(z);
        t2_plus.sort_by(|a, b| a.limbs.cmp(&b.limbs));
        assert!(equation_check(&l.t1, &l.t2, &t1_del, &t2_plus, &[]), "expected: the v3 equation is unsound");
        let forged = Layer::build_with_order(t1_del, t2_plus);
        assert!(forged.violations().is_empty(), "expected: the order and density constraints do not catch it either");
    }

    #[test]
    fn attack_shrunken_m_trips_endr() {
        let cells = honest_cells(17);
        let mut l = Layer::build(cells);
        l.m -= 1; // claim a smaller prefix than the occupancy shows
        assert!(l.violations().iter().any(|v| v.starts_with("endr")), "shrunken M must trip the end-value constraint");
    }

    #[test]
    fn attack_fake_limbs_rejected_by_reader() {
        let cells = honest_cells(19);
        let l = Layer::build(cells);
        let mut lf = l.clone();
        let victim = lf.t2[0].clone();
        let mut limbs = victim.limbs;
        limbs[0] = (limbs[0] % (BASE - 1)) + 1;
        lf.t2[0] = Cell { limbs, ..victim };
        // the reader must reject the forged row on the hash join
        let rows = reader(&lf, &[0; NLIMB], &[SENT; NLIMB]);
        assert!(rows.is_err(), "forged limbs must be rejected by the reader hash join");
    }
}
