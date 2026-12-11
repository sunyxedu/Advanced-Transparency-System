//! Experiments written by an independent reviewer (a separately prompted model instance working on a private copy, 2026-12-01).
//! They demonstrated findings R1-R4 against the code as it was then; the messages below state what must hold after the fixes.
use crate::dict::{self, Dict, Digest};
use crate::fri::Params;
use crate::gf::{self, E};
use crate::table::Entry;

fn toy() -> Params { Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 } }
fn mk(ep: u64, n: usize) -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("r{}-{}", ep, k).into_bytes(), format!("val{}-{}", ep, k).into_bytes())).collect() }
fn hits_json(r: &Option<Vec<dict::Hit>>) -> String {
    r.as_ref().map(|h| format!("[{}]", h.iter().map(|x| format!("[{},{},{:?}]", x.epoch, x.level, x.vh)).collect::<Vec<_>>().join(","))).unwrap_or("null".into())
}
fn run_json(dg: &Digest, cases: &[String]) -> String { format!("{{\"mode\":0,\"attacked\":true,\"epoch_audit_accepted\":true,\"digest\":{},\"cases\":[{}]}}", super::jdigest(dg), cases.join(",")) }
fn write_json(p: &Params, file: &str, runs: &[String]) {
    let js = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"runs\":[{}]}}", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, runs.join(","));
    std::fs::write(file, js).unwrap(); println!("wrote {}", file);
}

/// R1: entries of one label that share (epoch, seq).  The batch is chosen by the server, so nothing forces seq to be unique.
pub fn ties(out: &str) {
    let p = toy(); let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
    for ep in 1..=3u64 { let t = d.append(&mk(ep, 40), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    // epoch 4: six entries for the label "tie", all with seq = 777 and different values, plus honest filler
    d.epoch += 1; let ep = d.epoch;
    let mut es: Vec<Entry> = (0..6).map(|k| Entry::new(b"tie", format!("value-{}", k).as_bytes(), ep, 777)).collect();
    for (l, v) in mk(ep, 30) { d.seq += 1; es.push(Entry::new(&l, &v, ep, d.seq)); }
    let t = d.append_core(es, false, false); let dg4 = d.digest();
    let acc4 = dict::verify_transition(&p, prev.as_ref(), &dg4, &t);
    let pf4 = d.lookup(b"tie"); let h4 = dict::verify_lookup(&p, &dg4, b"tie", &pf4);
    let lv: Vec<usize> = h4.as_ref().unwrap().iter().map(|h| h.level).collect();
    println!("review R1 ties: transition with six entries of one label sharing (epoch, seq) accepted by the auditor = {}; hits = {} at levels {:?}", acc4, h4.as_ref().unwrap().len(), lv);
    let case4 = format!("{{\"label\":\"tie\",\"rust_hits\":{},\"proof\":{}}}", hits_json(&h4), super::jpath(&pf4));
    // epoch 5: an honest-looking merge that rewrites every level but places the cells in the opposite order
    let mut d5 = d.clone(); d5.rev_place = true; d5.flat = true;
    let t5 = d5.append(&mk(5, 3), false); let dg5 = d5.digest();
    let acc5 = dict::verify_transition(&p, Some(&dg4), &dg5, &t5);
    let pf5 = d5.lookup(b"tie"); let h5 = dict::verify_lookup(&p, &dg5, b"tie", &pf5);
    let set = |h: &Option<Vec<dict::Hit>>| { let mut v: Vec<(u64, u64, [u64; 4])> = h.as_ref().unwrap().iter().map(|x| (x.epoch, x.seq, x.vh)).collect(); v.sort(); v };
    let last = |h: &Option<Vec<dict::Hit>>| h.as_ref().unwrap().last().unwrap().vh[0];
    let order = |h: &Option<Vec<dict::Hit>>| -> Vec<(u64, u64, [u64; 4])> { h.as_ref().unwrap().iter().map(|x| (x.epoch, x.seq, x.vh)).collect() };
    println!("review R1 ties: a later merge that places the cells in the opposite order is accepted = {}; same set of entries before and after = {}; same order of the answer = {}; last entry of the answer changed without any new entry = {} (must be false)",
        acc5, set(&h4) == set(&h5), order(&h4) == order(&h5), last(&h4) != last(&h5));
    let case5 = format!("{{\"label\":\"tie\",\"rust_hits\":{},\"proof\":{}}}", hits_json(&h5), super::jpath(&pf5));
    write_json(&p, out, &[run_json(&dg4, &[case4]), run_json(&dg5, &[case5])]);
}

/// R2: a digest whose final polynomial has a non-canonical coefficient encoding (v + p).  Rust rejects it, the Python verifier does not look.
pub fn fin_encoding(out: &str) {
    let p = toy(); let mut d = Dict::new(p); d.keep_empty = true;
    // epoch 1: empty batch, one all-empty level-0 table: every column is zero, so the lookup chain and its final polynomial are zero
    d.epoch += 1; let t = d.append_core(vec![], false, false); let dg = d.digest();
    let acc = dict::verify_transition(&p, None, &dg, &t);
    let pf = d.lookup(b"anyone"); let h = dict::verify_lookup(&p, &dg, b"anyone", &pf);
    let mut bad = dg.clone(); assert!(bad.fin[0].0[0] < u64::MAX - gf::P); bad.fin[0].0[0] += gf::P;       // same field element, second 64-bit encoding
    let hb = dict::verify_lookup(&p, &bad, b"anyone", &pf); let accb = dict::verify_transition(&p, None, &bad, &t);
    println!("review R2 non-canonical final polynomial: honest digest: auditor accepts = {}, lookup = {:?}; digest with fin[0] written as 0 + p: auditor accepts = {}, lookup = {:?} (both must reject; the Python verifier is compared on the exported file)", acc, h.as_ref().map(|x| x.len()), accb, hb.as_ref().map(|x| x.len()));
    let c0 = format!("{{\"label\":\"anyone\",\"rust_hits\":{},\"proof\":{}}}", hits_json(&h), super::jpath(&pf));
    let c1 = format!("{{\"label\":\"anyone\",\"rust_hits\":{},\"proof\":{}}}", hits_json(&hb), super::jpath(&pf));
    write_json(&p, out, &[run_json(&dg, &[c0]), run_json(&bad, &[c1])]);
}

/// R3: verify_span accepts intervals that are not aligned (start not a multiple of the length), and digest field groots[0] is not bound.
pub fn misc() {
    let p = toy(); let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut snaps = Vec::new(); let mut digs = Vec::new();
    let mut last_t = None;
    for ep in 1..=7u64 { let t = d.append(&mk(ep, 30), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); snaps.push(d.snapshot()); digs.push(dg.clone()); if ep == 7 { last_t = Some((prev.clone(), t)); } prev = Some(dg); }
    // spans (3,5] and (1,5]: lengths 2 and 4, starts not multiples of the length
    let d5 = { let mut x = Dict::new(p); let mut pv: Option<Digest> = None; for ep in 1..=5u64 { let t = x.append(&mk(ep, 30), false); let dg = x.digest(); assert!(dict::verify_transition(&p, pv.as_ref(), &dg, &t)); pv = Some(dg); } x };
    let s35 = d5.span_prove(&snaps[2], (&digs[2], &digs[4]), false); let s15 = d5.span_prove(&snaps[0], (&digs[0], &digs[4]), false);
    let d6 = { let mut x = Dict::new(p); let mut pv: Option<Digest> = None; for ep in 1..=6u64 { let t = x.append(&mk(ep, 30), false); let dg = x.digest(); assert!(dict::verify_transition(&p, pv.as_ref(), &dg, &t)); pv = Some(dg); } x };
    let s46 = d6.span_prove(&snaps[3], (&digs[3], &digs[5]), false);
    println!("review R3 span alignment: unaligned spans (3,5] accepted = {}, (1,5] accepted = {} (must be false); aligned span (4,6] accepted = {}", dict::verify_span(&p, &digs[2], &digs[4], &s35), dict::verify_span(&p, &digs[0], &digs[4], &s15), dict::verify_span(&p, &digs[3], &digs[5], &s46));
    let (pv, mut t) = last_t.unwrap(); let mut g = digs[6].clone(); g.groots[0] = [0x5Au8; 32];
    let pf = d.lookup(b"r3-1");
    let a_dig = dict::verify_transition(&p, pv.as_ref(), &g, &t); let l_dig = dict::verify_lookup(&p, &g, b"r3-1", &pf).is_some();
    let ok_proof = dict::verify_transition(&p, pv.as_ref(), &digs[6], &t) && dict::verify_lookup(&p, &digs[6], b"r3-1", &pf).is_some();
    t.merge.groots[0] = [0x5Au8; 32]; let bad_proof = dict::verify_transition(&p, pv.as_ref(), &digs[6], &t);
    println!("review R4 unused field groots[0]: untouched digest and proof accepted = {}; digest with groots[0] replaced: auditor accepts = {}, lookup accepted = {}; merge proof with its groots[0] replaced accepted = {} (the last three must be false)", ok_proof, a_dig, l_dig, bad_proof);
    let _ = E::ZERO;
}
pub fn extra(a: &[String]) {
    match a[0].as_str() { "field" => field(), "diff" => diff(&a[1]), _ => println!("unknown review experiment") }
}
/// R5: field arithmetic against a u128 reference on edge values and random values
pub fn field() {
    let pp = gf::P as u128; let mut rng = 0x9E3779B97F4A7C15u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
    let edge: Vec<u64> = vec![0, 1, 2, 0xFFFF_FFFF, 0x1_0000_0000, 0x1_0000_0001, gf::P - 1, gf::P - 2, gf::P - 0xFFFF_FFFF, gf::P - 0x1_0000_0000, 0xFFFF_FFFF_0000_0000, 0x8000_0000_0000_0000, 0x7FFF_FFFF_FFFF_FFFF, 0xFFFF_FFFE_FFFF_FFFF];
    let mut vals = edge.clone(); for _ in 0..4000 { vals.push(next() % gf::P); }
    let (mut n, mut bad) = (0u64, 0u64);
    for (i, &a) in vals.iter().enumerate() { for &b in vals.iter().skip(i % 37).step_by(37).chain(edge.iter()) {
        n += 3;
        if gf::add(a, b) as u128 != (a as u128 + b as u128) % pp { bad += 1; }
        if gf::sub(a, b) as u128 != (a as u128 + pp - b as u128) % pp { bad += 1; }
        if gf::mul(a, b) as u128 != (a as u128 * b as u128) % pp { bad += 1; }
    } }
    // multiplication with one arbitrary 64-bit operand (mulb(ep), mulb(1 << i) are called with non-reduced integers)
    for &a in vals.iter().take(600) { for &b in &[u64::MAX, gf::P, gf::P + 1, u64::MAX - 1, 1u64 << 63] { n += 1; if gf::mul(a, b) as u128 != (a as u128 * (b as u128 % pp)) % pp { bad += 1; } } }
    let mut ebad = 0u64;
    for k in 0..3000 { let e = E([vals[(7 * k) % vals.len()], vals[(11 * k + 3) % vals.len()], vals[(13 * k + 5) % vals.len()]]); if e.is_zero() { continue; }
        if e.mul(e.inv()) != E::ONE { ebad += 1; } if !gf::canon_e(&[e.inv()]) { ebad += 1; } }
    // 2 must be a non-cube, 7 a generator of the 2^32 subgroup
    let cube = gf::pow(2, (gf::P - 1) / 3) == 1; let r32 = gf::root(32); let ord_ok = gf::pow(r32, 1u64 << 31) == gf::P - 1;
    println!("review R5 field: {} base operations checked against u128 arithmetic, mismatches = {}; extension inverse failures = {}; 2 is a cube = {}; root(32) has order 2^32 = {}", n, bad, ebad, cube, ord_ok);
}

/// R6: differential test of dict::verify_lookup against verify_lookup.py on mutated (digest, proof) pairs.
pub fn diff(out: &str) {
    use crate::dict::Path;
    let p = toy(); let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
    for ep in 1..=9u64 { let t = d.append(&mk(ep, 55), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let dg0 = prev.unwrap(); let pp = gf::P;
    let mut rng = 0xD1B54A32D192ED03u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng as usize };
    let labels = ["r9-7", "r3-0", "r7-51", "r1-1", "ghost", "nobody2"];
    let nonc = |v: u64| -> u64 { if v < u64::MAX - pp { v + pp } else { u64::MAX } };
    let mut runs = Vec::new(); let (mut n, mut acc) = (0usize, 0usize); let mut per_kind = vec![(0usize, 0usize); 47];
    for kind in 0..47usize { for rep in 0..14usize {
        let label = labels[(kind + rep) % labels.len()]; let mut dg = dg0.clone(); let mut pf: Path = d.lookup(label.as_bytes());
        let ne: Vec<usize> = (0..dg.roots.len()).filter(|i| dg.roots[*i].is_some()).collect(); let em: Vec<usize> = (0..dg.roots.len()).filter(|i| dg.roots[*i].is_none()).collect();
        let some_rows: Vec<usize> = (0..pf.rows.len()).filter(|i| pf.rows[*i].is_some()).collect(); let none_rows: Vec<usize> = (0..pf.rows.len()).filter(|i| pf.rows[*i].is_none()).collect();
        let r = next(); let r2 = next(); let r3 = next();
        let ok = match kind {
            0 => true,
            1 => { let i = r % dg.fin.len(); dg.fin[i].0[r2 % 3] ^= 1; true }
            2 => { let i = r % dg.fin.len(); let v = dg.fin[i].0[r2 % 3]; dg.fin[i].0[r2 % 3] = nonc(v); true }
            3 => { dg.fin.pop(); true }
            4 => { dg.fin.push(E::ZERO); true }
            5 => { let i = ne[r % ne.len()]; let mut v = dg.pins[i].unwrap(); v.0[r2 % 3] ^= 1; dg.pins[i] = Some(v); true }
            6 => { let i = ne[r % ne.len()]; let mut v = dg.pins[i].unwrap(); v.0[r2 % 3] = nonc(v.0[r2 % 3]); dg.pins[i] = Some(v); true }
            7 => { let i = ne[r % ne.len()]; dg.pins[i] = None; true }
            8 => { if em.is_empty() { false } else { dg.pins[em[r % em.len()]] = Some(E::ZERO); true } }
            9 => { let i = 1 + r % (dg.groots.len() - 1); dg.groots[i][r2 % 32] ^= 1; true }
            10 => { dg.groots[0][r2 % 32] ^= 1; true }
            11 => { dg.groots.pop(); true }
            12 => { dg.groots.push([0u8; 32]); true }
            13 => { let i = ne[r % ne.len()]; dg.roots[i].as_mut().unwrap()[r2 % 32] ^= 1; true }
            14 => { let i = ne[r % ne.len()]; dg.roots[i] = None; dg.pins[i] = None; true }
            15 => { if em.is_empty() { false } else { let i = em[r % em.len()]; dg.roots[i] = Some([1u8; 32]); dg.pins[i] = Some(E::ZERO); true } }
            16 => { dg.roots.push(None); dg.pins.push(None); true }
            17 => { if dg.roots.last().unwrap().is_none() { dg.roots.pop(); dg.pins.pop(); true } else { false } }
            18 => { dg.epoch = 0; true }
            19 => { dg.epoch = (r % 9) as u64; true }
            20 => { dg.epoch += 1 + (r % 5) as u64; true }
            21 => { if pf.ops.is_empty() { false } else { let o = r % pf.ops.len(); let k = r2 % pf.ops[o].0.len(); pf.ops[o].0[k].0[r3 % 3] ^= 1; true } }
            22 => { if pf.ops.is_empty() { false } else { let o = r % pf.ops.len(); let k = r2 % pf.ops[o].0.len(); let v = pf.ops[o].0[k].0[r3 % 3]; pf.ops[o].0[k].0[r3 % 3] = nonc(v); true } }
            23 => { let o = r % pf.ops.len(); pf.ops[o].0.pop(); true }
            24 => { let o = r % pf.ops.len(); pf.ops[o].0.push(E::ZERO); true }
            25 => { let o = r % pf.ops.len(); let k = r2 % pf.ops[o].1.len(); pf.ops[o].1[k][r3 % 32] ^= 1; true }
            26 => { let o = r % pf.ops.len(); pf.ops[o].1.pop(); true }
            27 => { let o = r % pf.ops.len(); pf.ops[o].1.push([0u8; 32]); true }
            28 => { pf.ops.pop(); true }
            29 => { let l = pf.ops.last().unwrap().clone(); pf.ops.push(l); true }
            30 => { let i = some_rows[r % some_rows.len()]; let row = &mut pf.rows[i].as_mut().unwrap().0; let k = r2 % row.len(); row[k] ^= 1; true }
            31 => { let i = some_rows[r % some_rows.len()]; let row = &mut pf.rows[i].as_mut().unwrap().0; let small: Vec<usize> = (0..row.len()).filter(|k| row[*k] < u64::MAX - pp).collect(); if small.is_empty() { false } else { let k = small[r2 % small.len()]; row[k] += pp; true } }
            32 => { let i = some_rows[r % some_rows.len()]; pf.rows[i].as_mut().unwrap().0.pop(); true }
            33 => { let i = some_rows[r % some_rows.len()]; pf.rows[i].as_mut().unwrap().0.push(0); true }
            34 => { let i = some_rows[r % some_rows.len()]; let pth = &mut pf.rows[i].as_mut().unwrap().1; match r2 % 3 { 0 => { let k = r3 % pth.len(); pth[k][3] ^= 1; } 1 => { pth.pop(); } _ => { pth.push([0u8; 32]); } } true }
            35 => { let i = some_rows[r % some_rows.len()]; pf.rows[i] = None; true }
            36 => { if none_rows.is_empty() { false } else { let s = pf.rows[some_rows[0]].clone(); pf.rows[none_rows[r % none_rows.len()]] = s; true } }
            37 => { if r % 2 == 0 { pf.rows.pop(); } else { pf.rows.push(None); } true }
            38 => { let i = some_rows[r % some_rows.len()]; let row = &mut pf.rows[i].as_mut().unwrap().0; let (a, b) = (r2 % row.len(), r3 % row.len()); row.swap(a, b); true }
            39 => { // a proof for another label presented for this one
                   pf = d.lookup(labels[(kind + rep + 1) % labels.len()].as_bytes()); true }
            // layer pins (added after the review): one limb changed, a second encoding of the same element, the unused pin of layer 0
            // set, one pin missing, one too many, two pins swapped
            40 => { let i = 1 + r % (dg.lpins.len() - 1); dg.lpins[i].0[r2 % 3] ^= 1; true }
            41 => { let i = 1 + r % (dg.lpins.len() - 1); let v = dg.lpins[i].0[r2 % 3]; dg.lpins[i].0[r2 % 3] = nonc(v); true }
            42 => { dg.lpins[0].0[r2 % 3] = 1 + (r % 5) as u64; true }
            43 => { dg.lpins.pop(); true }
            44 => { dg.lpins.push(E::ZERO); true }
            46 => { dg.epoch = pp + (r % 9) as u64; true }                                        // an epoch that is not a field element
            _ => { if dg.lpins.len() < 3 { false } else { let i = 1 + r % (dg.lpins.len() - 2); dg.lpins.swap(i, i + 1); true } }
        };
        if !ok { continue; }
        let res = dict::verify_lookup(&p, &dg, label.as_bytes(), &pf); n += 1; acc += res.is_some() as usize; per_kind[kind].0 += 1; per_kind[kind].1 += res.is_some() as usize;
        let case = format!("{{\"label\":\"{}\",\"kind\":{},\"rust_hits\":{},\"proof\":{}}}", label, kind, hits_json(&res), super::jpath(&pf));
        runs.push(run_json(&dg, &[case]));
    } }
    println!("review R6 differential test: {} mutated (digest, proof) pairs of 47 kinds written, the Rust verifier accepted {} of them (kinds with an accepted case: {:?})", n, acc, per_kind.iter().enumerate().filter(|(_, x)| x.1 > 0).map(|(k, x)| (k, x.1, x.0)).collect::<Vec<_>>());
    write_json(&p, out, &runs);
}
