use crate::native::{extensions, field, Proof, Table, WIDTH};
use anyhow::{ensure, Result};
use risc0_circuit_recursion::CIRCUIT;
use risc0_zkp::adapter::TapsProvider;
use risc0_zkp::core::ntt::{bit_reverse, interpolate_ntt};
use risc0_zkp::field::{
    baby_bear::{BabyBearElem as Fp, BabyBearExtElem as Ext},
    Elem, ExtElem, RootsOfUnity,
};
use risc0_zkp::{FRI_FOLD, INV_RATE};
use std::collections::{BTreeMap, BTreeSet};

fn eval(coeffs: &[Ext], x: Ext) -> Ext {
    coeffs.iter().rev().fold(Ext::ZERO, |y, &c| y * x + c)
}

pub fn first(p: &Proof, xs: &BTreeSet<usize>, z: Ext, mix: Ext) -> Result<BTreeMap<usize, Ext>> {
    let taps = CIRCUIT.get_taps();
    let coeff = extensions(&p.taps)?;
    let mut combo = vec![Ext::ZERO; taps.tot_combo_backs + 1];
    let mut scales = Vec::new();
    let mut power = Ext::ONE;
    let mut next = 0;
    for reg in taps.regs() {
        let at = taps.combo_begin[reg.combo_id()] as usize;
        for j in 0..reg.size() {
            combo[at + j] += power * coeff[next + j];
        }
        next += reg.size();
        scales.push(power);
        power *= mix;
    }
    for _ in 0..INV_RATE * WIDTH {
        combo[taps.tot_combo_backs] += power * coeff[next];
        scales.push(power);
        power *= mix;
        next += 1;
    }
    ensure!(next == coeff.len(), "unmatched DEEP taps");
    let back = Fp::ROU_REV[p.globals.last().copied().unwrap() as usize];
    let gen = Fp::ROU_FWD[p.tables[0].n.ilog2() as usize];
    let mut result = BTreeMap::new();
    for &i in xs {
        let x = Ext::from(gen.pow(i));
        let mut totals = vec![Ext::ZERO; taps.combos_size() + 1];
        for (reg, &power) in taps.regs().zip(&scales) {
            totals[reg.combo_id()] +=
                power * Fp::new_raw(p.tables[reg.group()].rows[&i][reg.offset()]);
        }
        for (&w, &power) in p.tables[3].rows[&i].iter().zip(&scales[taps.reg_count()..]) {
            totals[taps.combos_size()] += power * Fp::new_raw(w);
        }
        let mut value = Ext::ZERO;
        for (c, info) in taps.combos().enumerate() {
            let lo = taps.combo_begin[c] as usize;
            let hi = taps.combo_begin[c + 1] as usize;
            let den = info
                .slice()
                .iter()
                .fold(Ext::ONE, |v, &d| v * (x - z * back.pow(d as usize)));
            value += (totals[c] - eval(&combo[lo..hi], x)) * den.inv();
        }
        value += (totals[taps.combos_size()] - combo[taps.tot_combo_backs])
            * (x - z.pow(INV_RATE)).inv();
        result.insert(i, value);
    }
    Ok(result)
}

pub fn fold(table: &Table, mix: Ext) -> Result<BTreeMap<usize, Ext>> {
    let back = Fp::ROU_REV[(table.n * FRI_FOLD).ilog2() as usize];
    let mut result = BTreeMap::new();
    for (&i, words) in &table.rows {
        let row = field(words)?;
        let mut group: Vec<_> = (0..FRI_FOLD)
            .map(|k| Ext::from_subelems((0..WIDTH).map(|j| row[j * FRI_FOLD + k])))
            .collect();
        interpolate_ntt::<Fp, Ext>(&mut group);
        bit_reverse(&mut group);
        result.insert(i, eval(&group, mix * back.pow(i)));
    }
    Ok(result)
}

/// The stock final polynomial serializes one whole coefficient vector per base-field lane.
pub fn high_coefficients(polynomial: &[u32], degree: usize, queries: usize) -> Vec<u32> {
    let r = queries.min(degree);
    polynomial
        .chunks_exact(degree)
        .flat_map(|plane| plane[r..].iter().copied())
        .collect()
}

pub fn restore_polynomial(
    high: &[u32],
    degree: usize,
    values: &BTreeMap<usize, Ext>,
) -> Result<Vec<u32>> {
    let r = degree.min(values.len());
    ensure!(
        r > 0 && high.len() == WIDTH * (degree - r),
        "bad terminal polynomial budget"
    );
    let tail = field(high)?;
    let hi: Vec<_> = (0..degree - r)
        .map(|i| Ext::from_subelems((0..WIDTH).map(|lane| tail[lane * (degree - r) + i])))
        .collect();
    let gen = Fp::ROU_FWD[(degree * INV_RATE).ilog2() as usize];
    let nodes: Vec<_> = values.keys().take(r).map(|&idx| gen.pow(idx)).collect();
    let mut differences: Vec<_> = values
        .values()
        .take(r)
        .zip(&nodes)
        .map(|(&y, &x)| y - eval(&hi, Ext::from(x)) * x.pow(r))
        .collect();
    for step in 1..r {
        for i in (step..r).rev() {
            let delta = nodes[i] - nodes[i - step];
            ensure!(delta != Fp::ZERO, "duplicate terminal abscissa");
            differences[i] = (differences[i] - differences[i - 1]) * delta.inv();
        }
    }
    let mut coeffs = vec![differences[r - 1]];
    for i in (0..r - 1).rev() {
        coeffs.push(Ext::ZERO);
        for j in (1..coeffs.len()).rev() {
            coeffs[j] = coeffs[j - 1] - coeffs[j] * nodes[i];
        }
        coeffs[0] = differences[i] - coeffs[0] * nodes[i];
    }
    coeffs.extend(hi);
    for (&i, &y) in values {
        ensure!(
            eval(&coeffs, Ext::from(gen.pow(i))) == y,
            "inconsistent terminal evaluations"
        );
    }
    Ok((0..WIDTH)
        .flat_map(|lane| {
            coeffs
                .iter()
                .map(move |c| c.subelems()[lane].as_u32_montgomery())
        })
        .collect())
}
