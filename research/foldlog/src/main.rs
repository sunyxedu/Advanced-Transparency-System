mod t2; mod gf; mod ntt; mod merkle; mod fri; mod table; mod merge; mod dict; mod baseline; mod par; mod ledger; mod review; mod review_b; mod review_d; mod review_f; mod review_h; mod review_i; mod review_j;
use fri::Params;
use table::{Entry, Kind, Table};

pub fn place(p: &Params, level: usize, es: &[Entry]) -> (Vec<Vec<Entry>>, Vec<Entry>) {
    let n = 1usize << p.j(level); let mut slots = vec![Vec::new(); n]; let mut left = Vec::new();
    for e in es { let s = (e.addr as usize) & (n - 1); if slots[s].len() < p.b { slots[s].push(e.clone()); } else { left.push(e.clone()); } }
    (slots, left)
}
pub fn batch_table(p: &Params, epoch: u64, es: &[Entry]) -> Table {
    let mut i = 0; while (p.b << p.j(i)) < es.len() { i += 1; }
    let n = 1usize << p.j(i); let mut slots = vec![Vec::new(); n];
    for (k, e) in es.iter().enumerate() { slots[k / p.b].push(e.clone()); }
    Table::build(p, Kind::Batch(epoch), p.j(i), slots)
}
fn pubs(tabs: &[(&Table, bool)]) -> Vec<merge::TabPub> { tabs.iter().map(|(t, o)| merge::TabPub { kind: t.kind, logn: t.logn, root: t.root(), is_out: *o, pin: Some(t.pin) }).collect() }

fn test_merge() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let es: Vec<Entry> = (0..20u64).map(|k| Entry::new(format!("user{}", k).as_bytes(), b"key", 5, k)).collect();
    let batch = batch_table(&p, 5, &es);
    let run = |name: &str, out_es: Vec<Entry>, mutate: &dyn Fn(&mut Vec<Vec<Entry>>)| {
        let (mut slots, left) = place(&p, 2, &out_es); assert!(left.is_empty()); mutate(&mut slots);
        let lvl = Table::build(&p, Kind::Level(2), p.j(2), slots);
        let tabs = [(&batch, false), (&lvl, true)];
        let (pf, honest) = merge::prove(&p, &tabs, 0, false, 0, None, None, None);
        println!("merge {:<22} prover_consistent={} verify={} bytes={}", name, honest, merge::verify(&p, &pubs(&tabs), 0, &pf, None, None), pf.bytes());
    };
    run("honest", es.clone(), &|_| {});
    run("drop one entry", es[1..].to_vec(), &|_| {});
    let mut e2 = es.clone(); e2[3].vh[0] ^= 1; run("alter value", e2, &|_| {});
    let mut e3 = es.clone(); e3[3].epoch = 4; run("backdate epoch", e3, &|_| {});
    run("misplace entry", es.clone(), &|s| { let n = s.len(); let i = (0..n).find(|i| !s[*i].is_empty()).unwrap(); let e = s[i].pop().unwrap(); let j = (i + 1) % n; s[j].push(e); });
    let mut e5 = es.clone(); e5.push(es[0].clone()); run("duplicate entry", e5, &|_| {});
}
fn test_dict() {
    use std::collections::HashMap;
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    let mut truth: HashMap<String, Vec<u64>> = HashMap::new(); let mut rng = 12345u64;
    let mut next = || { rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); (rng >> 33) as usize };
    let (mut ok_t, mut ok_l, mut nl, mut maxl, mut maxt) = (0, 0, 0, 0, 0);
    for ep in 1..=30u64 {
        let mut items = Vec::new();
        for k in 0..40 { let id = if k % 4 == 0 && !truth.is_empty() { next() % (truth.len() + 1) } else { truth.len() + 1000 * k };
            let l = format!("user{}", id); truth.entry(l.clone()).or_default().push(ep); items.push((l.into_bytes(), format!("key@{}", ep).into_bytes())); }
        let t = d.append(&items, true); let dg = d.digest();
        ok_t += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; maxt = maxt.max(t.bytes());
        let labels: Vec<String> = truth.keys().cloned().collect();
        for q in 0..25 {
            let l = if q < 20 { labels[next() % labels.len()].clone() } else { format!("absent{}", next()) };
            let pf = d.lookup(l.as_bytes()); nl += 1; maxl = maxl.max(pf.bytes());
            let want: Vec<u64> = truth.get(&l).cloned().unwrap_or_default();
            if let Some(h) = dict::verify_lookup(&p, &dg, l.as_bytes(), &pf) { ok_l += (h.iter().map(|x| x.epoch).collect::<Vec<_>>() == want) as usize; }
        }
        prev = Some(dg);
    }
    println!("dict: entries={} transitions_ok={}/30 lookups_ok={}/{} max_lookup_bytes={} max_transition_bytes={}", d.count(), ok_t, ok_l, nl, maxl, maxt);
}
fn test_gap_attack(adaptive: bool) {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    let mk = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("user{}-{}", ep, k).into_bytes(), b"honest-key".to_vec())).collect() };
    for ep in 1..=6u64 { let t = d.append(&mk(ep, 60), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    // epoch 7: the server corrupts the committed word at the single position holding the victim's value
    let victim = b"user7-3".to_vec(); d.strict = false; d.adaptive = adaptive; d.attack = Some(victim.clone());
    let t = d.append(&mk(7, 60), false); let dg = d.digest();
    let accepted = dict::verify_transition(&p, prev.as_ref(), &dg, &t);
    let pf = d.lookup(&victim);
    // what a plain Merkle read of the same row would conclude
    let (_, addr) = table::label_id(&victim); let mut plain = None;
    for (n, i) in (0..=dg.top().unwrap()).rev().enumerate() {
        if let (Some(root), Some((row, pth))) = (&dg.roots[i], &pf.rows[n]) {
            let idx = ((addr as usize) & ((1 << p.j(i)) - 1)) << p.rho;
            let okm = merkle::verify(root, idx, merkle::hash_row(row), pth, p.dlog(i));
            let (lh, _) = table::label_id(&victim); let cw = table::Kind::Level(i).cw(&p); let nt = p.g - 1 - i;
            for c in 0..p.b { let cell = &row[c * cw..(c + 1) * cw]; if cell[0] == 1 && cell[1 + nt..1 + nt + 4] == lh {
                let honest = table::Entry::new(&victim, b"honest-key", 0, 0).vh; plain = Some((okm, cell[1 + nt + 4..1 + nt + 8] != honest)); } }
        }
    }
    let fold = dict::verify_lookup(&p, &dg, &victim, &pf).is_some();
    let other = b"user5-9".to_vec(); let fold_other = dict::verify_lookup(&p, &dg, &other, &d.lookup(&other)).map(|h| h.len());
    println!("gap attack (adaptive={}): epoch audit accepted={} | plain Merkle read (path ok, value corrupted)={:?} | fold-path lookup of victim accepted={} | unrelated label hits={:?}", adaptive, accepted, plain, fold, fold_other);
}
fn bench(a: &[String]) {
    use std::time::Instant;
    let g = |i: usize| a[i].parse::<usize>().unwrap();
    let (n, k) = (g(0), g(1)); let p = Params { rho: g(2), a: g(3), j0: g(4), g: g(5), q: g(6), b: g(7) };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let mut labels: Vec<String> = Vec::new(); let mut vers: std::collections::HashMap<usize, usize> = Default::default();
    let (mut tprove, mut tver, mut mb, mut ab, mut maxtb, mut okt) = (0f64, 0f64, 0usize, 0usize, 0usize, 0usize); let (mut mmb, mut mmax) = (0usize, 0usize);
    let mut per_target: std::collections::BTreeMap<usize, (usize, usize, usize)> = Default::default();
    let epochs = n / k; let mut bkeys: Vec<u64> = Vec::new(); let (mut bsib, mut bmax) = (0usize, 0usize);
    for ep in 0..epochs {
        // every (label, version) pair is its own key, as in SEEMless/AKD; one label in eight is an update of an older label
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..k).map(|i| {
            let l = if i % 8 == 7 && ep > 0 { let b = (ep * 7919 + i * 104729) % (ep * k); let v = vers.entry(b).or_insert(1); *v += 1; format!("label-{}|v{}", b, v) } else { format!("label-{}|v1", ep * k + i) };
            labels.push(l.clone()); (l.into_bytes(), format!("value-{}-{}", ep, i).into_bytes()) }).collect();
        let mut nk: Vec<u64> = items.iter().map(|(l, _)| baseline::key(l)).collect(); nk.sort_unstable();
        let sb = baseline::append_siblings(&bkeys, &nk, 63); bsib += sb; bmax = bmax.max(baseline::audit_bytes(sb, k));
        bkeys.extend(nk); bkeys.sort_unstable();
        let t0 = Instant::now(); let t = d.append(&items, true); tprove += t0.elapsed().as_secs_f64();
        let dg = d.digest(); let t1 = Instant::now(); okt += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; tver += t1.elapsed().as_secs_f64();
        mb += t.merge.bytes(); ab += t.audit.bytes(); maxtb = maxtb.max(t.bytes()); mmb += t.merge.multi_bytes + t.audit.multi_bytes; mmax = mmax.max(t.merge.multi_bytes + t.audit.multi_bytes);
        let e = per_target.entry(t.target).or_insert((0, 0, 0)); e.0 += 1; e.1 += t.merge.bytes(); e.2 += t.audit.bytes();
        prev = Some(dg);
    }
    let dg = prev.unwrap(); let (mut lb, mut lh, mut lmax, mut okl, mut ts, mut tv) = (0usize, 0usize, 0usize, 0usize, 0f64, 0f64); let nq = 400;
    for q in 0..nq {
        let l = if q % 5 == 4 { format!("absent-{}", q) } else { labels[(q * 2654435761usize) % labels.len()].clone() };
        let t0 = Instant::now(); let pf = d.lookup(l.as_bytes()); ts += t0.elapsed().as_secs_f64();
        let t1 = Instant::now(); let r = dict::verify_lookup(&p, &dg, l.as_bytes(), &pf); tv += t1.elapsed().as_secs_f64();
        okl += r.map(|h| (q % 5 == 4) == h.is_empty()).unwrap_or(false) as usize; lb += pf.bytes(); lh += pf.hashes(); lmax = lmax.max(pf.bytes());
    }
    par::report();
    let top = d.top().unwrap(); let full = d.audit(top, true).bytes();
    let bpath: usize = (0..nq).map(|q| baseline::path_siblings(&bkeys, bkeys[(q * 2654435761usize) % bkeys.len()], 63)).sum::<usize>() / nq;
    let bver = baseline::hash_time(2 * bsib / epochs + 2 * k * 2) * 1e3;
    let store: usize = d.levels.iter().flatten().map(|t| 8 * t.lde.len() * (1usize << t.logn) + 64 * (1usize << (t.logn + p.rho))).sum::<usize>()
        + d.chain.as_ref().unwrap().layers.iter().flatten().map(|l| 8 * gf::DEG * l.evals.len() + 64 * l.evals.len() / (1 << p.a)).sum::<usize>();
    let mem: usize = d.levels.iter().flatten().map(|t| 8 * t.lde.len() * t.lde[0].len() + 8 * t.coefs.len() * t.coefs[0].len() + 64 * t.lde[0].len()).sum::<usize>();
    println!("{{\"ext_degree\":{},\"n\":{},\"k\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"entries\":{},\"top_level\":{},\"transitions_ok\":\"{}/{}\",\"lookups_ok\":\"{}/{}\",\"lookup_mean_bytes\":{},\"lookup_max_bytes\":{},\"lookup_mean_hashes\":{},\"lookup_server_us\":{:.1},\"lookup_verify_us\":{:.1},\"digest_bytes\":{},\"merge_proof_mean_bytes\":{},\"chain_audit_mean_bytes\":{},\"transition_max_bytes\":{},\"full_chain_audit_bytes\":{},\"append_s_per_epoch\":{:.3},\"append_us_per_entry\":{:.1},\"audit_verify_ms_per_epoch\":{:.2},\"audit_multiproof_mean_bytes\":{},\"audit_multiproof_max_bytes\":{},\"baseline_audit_mean_bytes\":{},\"baseline_audit_max_bytes\":{},\"baseline_audit_verify_ms\":{:.2},\"baseline_lookup_bytes\":{},\"persistent_bytes_per_entry\":{},\"prototype_memory_bytes_per_entry\":{},\"committed_field_elements_per_update\":{},\"per_target\":\"{:?}\"}}",
        gf::DEG, n, k, p.rho, p.a, p.j0, p.g, p.q, p.b, d.count(), top, okt, epochs, okl, nq, lb / nq, lmax, lh / nq, ts * 1e6 / nq as f64, tv * 1e6 / nq as f64, dg.bytes(), mb / epochs, ab / epochs, maxtb, full,
        tprove / epochs as f64, tprove * 1e6 / (epochs * k) as f64, tver * 1e3 / epochs as f64,
        mmb / epochs, mmax, baseline::audit_bytes(bsib / epochs, k), bmax, bver, 32 * bpath + 64, store / d.count(), mem / d.count(), par::COMMITTED.load(std::sync::atomic::Ordering::Relaxed) as usize / (epochs * k), per_target);
}
fn campaign(trials: usize) {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mut rng = 0x9E3779B97F4A7C15u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng as usize };
    let mut stat = [[0usize; 4]; 5]; // per kind: trials, audit accepted, plain read accepted, fold-path accepted
    for tr in 0..trials {
        let kind = tr % 5; let pre = 1 + next() % 6; let sz = 20 + next() % 80;
        let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
        let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("t{}-e{}-{}", tr, ep, k).into_bytes(), b"v".to_vec())).collect() };
        for ep in 0..pre { let t = d.append(&mk(ep, sz), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
        let victim = format!("t{}-e{}-{}", tr, pre, next() % sz).into_bytes();
        d.strict = false; d.adaptive = next() % 2 == 0; d.attack = Some(victim.clone()); d.attack_kind = kind;
        let t = d.append(&mk(pre, sz), next() % 2 == 0); let dg = d.digest();
        let audit = dict::verify_transition(&p, prev.as_ref(), &dg, &t);
        let pf = d.lookup(&victim); let (_, addr) = table::label_id(&victim); let mut plain = false;
        for (n, i) in (0..=dg.top().unwrap()).rev().enumerate() {
            if let (Some(root), Some((row, pth))) = (&dg.roots[i], &pf.rows[n]) {
                let idx = ((addr as usize) & ((1 << p.j(i)) - 1)) << p.rho;
                if d.levels[i].as_ref().unwrap().patch.is_some() { plain = merkle::verify(root, idx, merkle::hash_row(row), pth, p.dlog(i)); }
            }
        }
        let fold = dict::verify_lookup(&p, &dg, &victim, &pf).is_some();
        stat[kind][0] += 1; stat[kind][1] += audit as usize; stat[kind][2] += plain as usize; stat[kind][3] += fold as usize;
    }
    let names = ["value hash", "occupancy flag", "label hash", "epoch stamp", "neighbour cell"];
    for k in 0..5 { println!("corrupt {:<15} trials={} epoch_audit_accepted={} plain_merkle_read_accepted={} fold_path_lookup_accepted={}", names[k], stat[k][0], stat[k][1], stat[k][2], stat[k][3]); }
}
/// Ablation with the same field, code, hash and FRI: (ours) levels + fold-path reads, against
/// (flat) one table rewritten every epoch and read by a polynomial-evaluation style opening (q fold paths, prover works over the whole table).
fn ablate(a: &[String]) {
    use std::time::Instant;
    let g = |i: usize| a[i].parse::<usize>().unwrap();
    let (n, k) = (g(0), g(1)); let p = Params { rho: g(2), a: g(3), j0: g(4), g: g(5), q: g(6), b: g(7) };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let epochs = n / k; let mut labels = Vec::new();
    let mk = |ep: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..k).map(|i| (format!("abl-{}-{}", ep, i).into_bytes(), b"v".to_vec())).collect() };
    let (mut t_lsm, mut ok) = (0f64, 0usize);
    for ep in 0..epochs - 2 { let items = mk(ep); labels.push(items[0].0.clone()); let t0 = Instant::now(); let t = d.append(&items, true); t_lsm += t0.elapsed().as_secs_f64();
        let dg = d.digest(); ok += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; prev = Some(dg); }
    let lsm_epoch = t_lsm / (epochs - 2) as f64;
    let dg = prev.clone().unwrap(); let (mut lb, mut ts) = (0usize, 0f64);
    for l in &labels { let t0 = Instant::now(); let pf = d.lookup(l); ts += t0.elapsed().as_secs_f64(); assert!(dict::verify_lookup(&p, &dg, l, &pf).map(|h| h.len() == 1).unwrap_or(false)); lb += pf.bytes(); }
    let (our_lookup_bytes, our_lookup_us) = (lb / labels.len(), ts * 1e6 / labels.len() as f64);
    d.flat = true; let mut flat_times = Vec::new();
    for ep in epochs - 2..epochs { let items = mk(ep); let t0 = Instant::now(); let t = d.append(&items, true); flat_times.push(t0.elapsed().as_secs_f64());
        let dg = d.digest(); ok += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; prev = Some(dg); }
    let tables = d.levels.iter().flatten().count(); let top = d.top().unwrap();
    let t0 = Instant::now(); d.rebuild_chain(None); let eval_s = t0.elapsed().as_secs_f64();
    let eval_bytes = d.audit(top, true).bytes();
    let dg = prev.unwrap(); let pf = d.lookup(&labels[0]); let fl = dict::verify_lookup(&p, &dg, &labels[0], &pf).map(|h| h.len() == 1).unwrap_or(false);
    println!("{{\"n\":{},\"k\":{},\"q\":{},\"threads\":{},\"transitions_ok\":\"{}/{}\",\"ours_append_s_per_epoch\":{:.3},\"flat_append_s_per_epoch\":{:.3},\"flat_tables\":{},\"ours_lookup_bytes\":{},\"ours_lookup_server_us\":{:.1},\"eval_read_bytes\":{},\"eval_read_server_s\":{:.3},\"fold_path_on_flat_bytes\":{},\"fold_path_on_flat_ok\":{}}}",
        n, k, p.q, par::threads(), ok, epochs, lsm_epoch, flat_times[1], tables, our_lookup_bytes, our_lookup_us, eval_bytes, eval_s, pf.bytes(), fl);
}
/// same job as research/stark_baseline's `kernel`: extend W columns of 2^h values by 2^rho and Merkle-commit the rows
fn kernel(a: &[String]) {
    let (h, w): (usize, usize) = (a[0].parse().unwrap(), a[1].parse().unwrap());
    let p = Params { rho: 3, a: 3, j0: 4, g: 4, q: 1, b: 1 };
    let mut x = 0x243F6A8885A308D3u64; let mut next = || { x ^= x << 13; x ^= x >> 7; x ^= x << 17; x % gf::P };
    let cols: Vec<Vec<u64>> = (0..w).map(|_| (0..1usize << h).map(|_| next()).collect()).collect();
    let t0 = std::time::Instant::now();
    let (lde, tree) = table::commit_cols(&p, &cols, h);
    let t = t0.elapsed().as_secs_f64(); std::hint::black_box(tree.root());
    let cells = (lde.len() * lde[0].len()) as f64;
    println!("{{\"impl\":\"foldlog\",\"log_rows\":{},\"width\":{},\"lde_cells\":{},\"threads\":\"{}\",\"total_s\":{:.4},\"ns_per_lde_cell\":{:.3}}}", h, w, cells as u64, par::threads(), t, t * 1e9 / cells);
}
/// Ambiguity attack: one committed table word is close to two codewords, A (honest) and B (victim's entry removed).
/// The merge proof is made from A, the lookup chain from B; each passes when all q queries avoid the other half.
/// The attacker grinds the two Fiat-Shamir transcripts independently.  usage: ambiguity Q [RUNS] [SEED]
fn ambiguity(a: &[String]) {
    use std::time::Instant;
    let q: usize = a[0].parse().unwrap(); let runs: usize = a.get(1).map(|s| s.parse().unwrap()).unwrap_or(1); let seed0: u64 = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(1);
    // mode: "nopins" = the protocol without out-of-domain pins (the attack as first found); "pinA" / "pinB" = pins on, the attacker
    // publishes the pin of the codeword with / without the victim's entry.  CAP = attempts per stage before giving up.
    let mode = a.get(3).map(|s| s.as_str()).unwrap_or("nopins"); let cap: u64 = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(u64::MAX);
    // "nopins": the protocol the attack was found against (no pins; the merge proof and the chain audit draw their positions
    // independently, so the attacker passes them one after the other).  "sharedonly": no pins, but the two share their positions as in
    // the current protocol (one joint search).  "pinA", "pinB": the current protocol.
    // "pinAs", "pinBs": the same two attackers with the final polynomials of their inconsistent chains interpolated through the slot
    // points (`fri::CHEAT_AT_SLOTS`), the strongest variant known against the current protocol: about rate^-q attempts.
    assert!(["nopins", "sharedonly", "pinA", "pinB", "pinAs", "pinBs"].contains(&mode)); let nop = mode == "nopins" || mode == "sharedonly"; let joint = mode != "nopins";
    fri::CHEAT_AT_SLOTS.store(mode.ends_with('s') && mode.starts_with("pin"), std::sync::atomic::Ordering::Relaxed);
    table::PINS_OFF.store(nop, std::sync::atomic::Ordering::Relaxed); fri::LAYER_PINS_OFF.store(nop, std::sync::atomic::Ordering::Relaxed); dict::SHARED_OFF.store(!joint, std::sync::atomic::Ordering::Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let mk = |ep: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..30).map(|k| (format!("amb{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    for ep in 0..3 { let t = d.append(&mk(ep), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let items = mk(3); let prev = prev.unwrap();
    let target = { let mut d2 = d.clone(); d2.append(&items, false).target }; assert!(target >= 1);
    // victim: an entry that is visible now and sits in a level the next merge rewrites
    let victim = (0..3).flat_map(|ep| mk(ep)).map(|x| x.0).find(|l| dict::verify_lookup(&p, &prev, l, &d.lookup(l)).map(|h| h.len() == 1 && h[0].level <= target).unwrap_or(false)).expect("victim");
    let other = b"amb0-1".to_vec();
    let pred = (0.5f64 + 0.5f64.powi(p.rho as i32 + 1)).powi(q as i32);   // ((1 + rate) / 2)^q
    let (mut tot_m, mut tot_c, mut wins, mut merge_passes) = (0u64, 0u64, 0usize, 0usize); let t0 = Instant::now();
    let (mut accepted, mut vic_rejected, mut vic_hidden, mut oth_rejected) = (0usize, 0usize, 0usize, 0usize);
    for run in 0..runs {
        let seed = seed0 + run as u64 * 7919;
        let attempt = |mn: u64, cn: u64| { let mut d2 = d.clone(); d2.strict = false; d2.amb = Some((victim.clone(), seed)); d2.amb_pin_b = mode.starts_with("pinB"); d2.merge_nonce = mn; d2.chain_tweak = Some((target, cn));
            let t = d2.append(&items, false); let dg = d2.digest(); let parts = dict::verify_parts(&p, Some(&prev), &dg, &t); (d2, dg, t, parts) };
        let (mut mn, mut cn) = (0u64, 0u64); let mut got = None;
        if joint {     // shared positions: one search, both arguments must pass on the same draw
            while mn < cap { mn += 1; tot_m += 1; let (d2, dg, t, (m, c)) = attempt(mn, mn); merge_passes += m as usize; if m && c { got = Some((d2, dg, t)); break; } }
        } else {
            let mut got_m = false; while mn < cap { mn += 1; tot_m += 1; if attempt(mn, 1).3 .0 { got_m = true; break; } }
            if !got_m { continue; } merge_passes += 1;
            while cn < cap { cn += 1; tot_c += 1; let (d2, dg, t, (m, c)) = attempt(mn, cn); assert!(m); if c { got = Some((d2, dg, t)); break; } }
        }
        let (d2, dg, t) = match got { Some(x) => x, None => continue };
        let full = dict::verify_transition(&p, Some(&prev), &dg, &t);
        let before = dict::verify_lookup(&p, &prev, &victim, &d.lookup(&victim)).map(|h| h.len());
        let after = dict::verify_lookup(&p, &dg, &victim, &d2.lookup(&victim)).map(|h| h.len());
        let oth = dict::verify_lookup(&p, &dg, &other, &d2.lookup(&other)).map(|h| h.len());
        let win = full && before == Some(1) && after == Some(0) && oth == Some(1); wins += win as usize;
        accepted += full as usize; vic_rejected += after.is_none() as usize; vic_hidden += (after == Some(0)) as usize; oth_rejected += oth.is_none() as usize;
        if run == 0 { eprintln!("q={} first forgery: merge attempts={} chain attempts={} transition accepted={} victim hits before={:?} after={:?} other label hits={:?}", q, mn, cn, full, before, after, oth); }
    }
    let el = t0.elapsed().as_secs_f64();
    println!("{{\"q\":{},\"mode\":\"{}\",\"positions\":\"{}\",\"runs\":{},\"attempt_cap_per_stage\":{},\"forgeries\":{},\"transitions_accepted\":{},\"then_victim_lookup_rejected\":{},\"then_victim_shown_absent\":{},\"then_other_label_lookup_rejected\":{},\"runs_where_the_merge_stage_passed\":{},\"mean_merge_attempts\":{:.1},\"mean_chain_attempts\":{:.1},\"predicted_attempts_each_without_pins\":{:.1},\"predicted_attempts_with_pins\":{:.0},\"seconds_per_attempt\":{:.4},\"log2_total_attempts\":{:.2},\"log2_predicted_total_without_pins\":{:.2}}}",
        q, mode, if joint { "shared by the merge proof and the chain audit" } else { "independent" }, runs, if cap == u64::MAX { "null".to_string() } else { cap.to_string() }, wins, accepted, vic_rejected, vic_hidden, oth_rejected, merge_passes, tot_m as f64 / runs as f64, tot_c as f64 / runs as f64, 1.0 / pred, 2f64.powi((p.rho * q) as i32), el / (tot_m + tot_c).max(1) as f64, ((tot_m + tot_c) as f64 / runs as f64).log2(), (2.0 / pred).log2());
    table::PINS_OFF.store(false, std::sync::atomic::Ordering::Relaxed); fri::LAYER_PINS_OFF.store(false, std::sync::atomic::Ordering::Relaxed); dict::SHARED_OFF.store(false, std::sync::atomic::Ordering::Relaxed);
    fri::CHEAT_AT_SLOTS.store(false, std::sync::atomic::Ordering::Relaxed);
}
/// Attack on the chain layers below the unique-decoding bound (`dict::ChainAmb`): a visible entry is removed from the answers of
/// accepted lookups although every transition is accepted.  usage: chainamb Q RUNS SEED MODE [CAP]
/// MODE (CAP = attempts per stage before giving up):
///   suffix  no layer pins, suffix audits accepted (the protocol before layer pins, with the rule for q >= 121 forced on a small q)
///   full    no layer pins, every chain audit a full one (the rule for small q in that protocol)
///   lpA     layer pins (the current protocol; suffix audits accepted); the server publishes the layer pin of the honest codeword g
///           in the first epoch and builds the lower layers of the second epoch from the other codeword g*
///   lpB     layer pins; the server publishes the layer pin of g* in the first epoch and continues with g* at once (one stage)
fn chain_ambiguity(a: &[String]) {
    use std::time::Instant; use std::sync::atomic::Ordering::Relaxed;
    let q: usize = a[0].parse().unwrap(); let runs: usize = a[1].parse().unwrap(); let seed0: u64 = a[2].parse().unwrap();
    let mode = a.get(3).map(|s| s.as_str()).unwrap_or("suffix"); assert!(["suffix", "full", "lpA", "lpB"].contains(&mode)); let cap: u64 = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(u64::MAX);
    let lp = mode == "lpA" || mode == "lpB"; fri::LAYER_PINS_OFF.store(!lp, Relaxed); dict::TOY.store(mode == "suffix", Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("ca{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    for ep in 0..3 { let t = d.append(&mk(ep, 30), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let prev = prev.unwrap(); let (e1, e2) = (mk(3, 30), mk(4, 20));
    // an honest run fixes the levels: the first epoch rewrites `level`, the second only the levels below it
    let (level, t2, honest_full) = { let mut x = d.clone(); let a1 = x.append(&e1, true); let a2 = x.append(&e2, true); (a1.target, a2.target, a2.audit.full) };
    assert!(level >= 1 && t2 + 1 == level && honest_full == (mode == "full"), "unexpected level structure");
    let after1 = { let mut x = d.clone(); x.append(&e1, true); x };
    let at_level = |l: &Vec<u8>| dict::verify_lookup(&p, &prev, l, &d.lookup(l)).map(|h| h.len() == 1).unwrap_or(false) && dict::verify_lookup(&p, &after1.digest(), l, &after1.lookup(l)).map(|h| h.len() == 1 && h[0].level == level).unwrap_or(false);
    let cands: Vec<Vec<u8>> = (0..3).flat_map(|ep| mk(ep, 30)).map(|x| x.0).filter(|l| at_level(l)).collect();
    let (victim, other) = (cands[0].clone(), cands[1].clone());
    let (mut tot1, mut tot2, mut wins, mut st1, mut acc2, mut rej_mid, mut hid_mid, mut hid, mut runs2) = (0u64, 0u64, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize); let t0 = Instant::now();
    for run in 0..runs {
        let before = dict::verify_lookup(&p, &prev, &victim, &d.lookup(&victim)).map(|h| h.len());
        // stage 1: the epoch that rewrites `level`; the choice of cosets is the grinding knob
        let mut got = None; let mut k = 0u64;
        while k < cap { k += 1; tot1 += 1;
            let mut d1 = d.clone(); d1.strict = false; d1.attack = Some(victim.clone()); d1.attack_kind = 1;
            d1.chain_amb = Some(dict::ChainAmb { level, seed: seed0 + 7919 * run as u64 + 104729 * k, star_fold: None, follow_star: mode == "lpB" });
            let t = d1.append(&e1, true); let dg = d1.digest();
            if dict::verify_transition(&p, Some(&prev), &dg, &t) { got = Some((d1, dg)); break; } }
        let (d1, dg1) = match got { Some(x) => x, None => continue }; st1 += 1;
        let mid = dict::verify_lookup(&p, &dg1, &victim, &d1.lookup(&victim)).map(|h| h.len()); rej_mid += mid.is_none() as usize; hid_mid += (mid == Some(0)) as usize;
        let oth1 = dict::verify_lookup(&p, &dg1, &other, &d1.lookup(&other)).map(|h| h.len());
        if mode == "lpB" {                                                            // one stage: the forgery, if any, is there already
            wins += (before == Some(1) && mid == Some(0) && oth1 == Some(1)) as usize;
            if run == 0 { eprintln!("q={} mode={} first run: victim hits before={:?} after stage 1={:?} other label={:?}", q, mode, before, mid, oth1); }
            continue;
        }
        // stage 2: the next epoch rewrites only lower levels; a garbage value at an unopened position re-randomises its transcript
        let mut got = None; let mut k = 0u64; runs2 += 1;
        while k < cap { k += 1; tot2 += 1;
            let mut d2 = d1.clone(); d2.chain_tweak = Some((t2, k));
            let t = d2.append(&e2, true); let dg = d2.digest();
            if dict::verify_transition(&p, Some(&dg1), &dg, &t) { got = Some((d2, dg)); break; } }
        let (d2, dg2) = match got { Some(x) => x, None => continue }; acc2 += 1;
        let after = dict::verify_lookup(&p, &dg2, &victim, &d2.lookup(&victim)).map(|h| h.len());
        let oth = dict::verify_lookup(&p, &dg2, &other, &d2.lookup(&other)).map(|h| h.len());
        hid += (after == Some(0)) as usize; wins += (before == Some(1) && after == Some(0) && oth == Some(1)) as usize;
        if run == 0 { eprintln!("q={} mode={} first run: victim hits before={:?} after stage 1={:?} after stage 2={:?} other label={:?}", q, mode, before, mid, after, oth); }
    }
    let pred = (0.5f64 + 0.5f64.powi(p.rho as i32 + 1)).powi(q as i32);
    println!("{{\"q\":{},\"mode\":\"{}\",\"layer_pins\":{},\"runs\":{},\"attempt_cap_per_stage\":{},\"attacked_level\":{},\"forgeries\":{},\"stage1_accepted\":{},\"victim_lookup_rejected_after_stage1\":{},\"victim_shown_absent_after_stage1\":{},\"stage2_accepted\":{},\"victim_shown_absent_after_stage2\":{},\"mean_stage1_attempts\":{:.1},\"mean_stage2_attempts\":{:.1},\"predicted_attempts_each_with_suffix_audits\":{:.1},\"predicted_attempts_at_rate_power\":{:.0},\"seconds\":{:.1}}}",
        q, mode, lp, runs, if cap == u64::MAX { "null".to_string() } else { cap.to_string() }, level, wins, st1, rej_mid, hid_mid, acc2, hid, tot1 as f64 / runs as f64, tot2 as f64 / runs2.max(1) as f64, 1.0 / pred, 2f64.powi((p.rho * q) as i32), t0.elapsed().as_secs_f64());
    dict::TOY.store(true, Relaxed); fri::LAYER_PINS_OFF.store(false, Relaxed);
}
/// Epochs without updates (found by the review of the pin and batching layer: they used to be rejected by every auditor).  Quiet epochs
/// at the start, after a merge emptied the small levels, and several in a row; every transition must be accepted, its fields must
/// have one encoding, lookups must stay correct, and a skip proof must have one encoding of its level field.
fn test_quiet_epochs() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let sizes = [0usize, 0, 40, 0, 40, 40, 0, 0, 5, 0, 40, 3, 0, 40, 0, 0];
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("qe{}-{}", ep, k).into_bytes(), format!("v{}", ep).into_bytes())).collect() };
    let (mut okt, mut quiet, mut quiet_ok, mut tried, mut acc) = (0usize, 0usize, 0usize, 0usize, 0usize); let mut targets = Vec::new();
    for suffix in [true, false] {
        let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let mut snaps = Vec::new(); let mut digs = Vec::new();
        for (ep, n) in sizes.iter().enumerate() {
            let t = d.append(&mk(ep, *n), suffix); let dg = d.digest(); let ok = dict::verify_transition(&p, prev.as_ref(), &dg, &t); okt += ok as usize;
            if *n == 0 { quiet += 1; quiet_ok += ok as usize; if suffix { targets.push(t.target); }
                // every other value of the structural fields of a quiet transition must be rejected
                let honest = (t.target, t.audit.start, t.audit.full, t.batch_logn); let mut t = t;
                for target in 0..p.g + 1 { for start in 0..p.g + 1 { for full in [false, true] { for bl in [honest.3, honest.3 + p.a, 0] {
                    if (target, start, full, bl) == honest { continue; }
                    t.target = target; t.audit.start = start; t.audit.full = full; t.batch_logn = bl; tried += 1; acc += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize;
                } } } }
            }
            snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg);
        }
        let dg = prev.unwrap(); let mut lok = true;
        for (ep, n) in sizes.iter().enumerate() { for k in 0..*n { let l = format!("qe{}-{}", ep, k).into_bytes(); lok &= dict::verify_lookup(&p, &dg, &l, &d.lookup(&l)).map(|h| h.len() == 1 && h[0].epoch == ep as u64 + 1).unwrap_or(false); } }
        lok &= dict::verify_lookup(&p, &dg, b"nobody", &d.lookup(b"nobody")).map(|h| h.is_empty()).unwrap_or(false);
        assert!(lok, "lookups after quiet epochs");
        if suffix {
            // skip proof over (8, 16]: accepted; with its level field raised or lowered: rejected
            let sp = d.span_prove(&snaps[7], (&digs[7], &digs[15]), false); let ok = dict::verify_span(&p, &digs[7], &digs[15], &sp);
            let mut alt = Vec::new(); for t2 in 0..p.g { if t2 != sp.t { let s2 = dict::Span { t: t2, proof: sp.proof.clone() }; alt.push(dict::verify_span(&p, &digs[7], &digs[15], &s2)); } }
            // a span over quiet epochs only, (6, 8]: nothing changed
            let sq = d_at(&snaps, 7).span_prove(&snaps[5], (&digs[5], &digs[7]), false); let okq = dict::verify_span(&p, &digs[5], &digs[7], &sq);
            println!("quiet epochs: skip proof over (8, 16] accepted={} with level field {}; with any other level field accepted={:?} (must all be false) | skip proof over the two quiet epochs (6, 8] accepted={}", ok, sp.t, alt, okq);
        }
    }
    println!("quiet epochs: {} of {} transitions accepted (two runs: suffix audits, full audits), among them {} of {} epochs without updates (targets {:?}) | every other combination of (target, audit start, audit kind, batch size) for a quiet transition: tried={} accepted={}", okt, 2 * sizes.len(), quiet_ok, quiet, targets, tried, acc);
}
fn d_at(snaps: &[dict::Dict], i: usize) -> dict::Dict { let mut x = snaps[i].clone(); x.strict = true; x }
/// The lookup chain's transcript binds the index of its top level (third pass of the proof review: without it two well-formed
/// digests that carry the same table root, pin, layer root and layer pin at different top levels drew the same first-round
/// challenges, although the formats of the table and of the layer differ between the two levels).
fn test_chain_level_binding() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 }; let z32 = [0u8; 32]; let e = |k: u64| gf::E([k, k + 1, k + 2]);
    let mk = |top: usize| { let mut d = dict::Digest { epoch: 1, roots: vec![None; p.g], pins: vec![None; p.g], groots: vec![z32; top + 1], lpins: vec![gf::E::ZERO; top + 1], fin: vec![gf::E::ZERO; 1 << p.j0] };
        d.roots[top] = Some([7u8; 32]); d.pins[top] = Some(e(11)); d.groots[top] = [9u8; 32]; d.lpins[top] = e(23); d };
    let (d3, d4) = (mk(3), mk(4)); let (c3, c4) = (dict::chain_challenges(&p, &d3), dict::chain_challenges(&p, &d4));
    let (c3, c4) = (c3.expect("well formed"), c4.expect("well formed"));
    println!("chain transcript binds the top level: two well-formed digests with the same (table root, pin, layer root, layer pin) at top levels 3 and 4: first-round challenges differ: xi={} z={} alpha={} (all must be true)", c3.0 != c4.0, c3.1 != c4.1, c3.2 != c4.2);
}
/// Every other value of the structural fields of a transition (target, audit start, audit kind, batch size) must be rejected, for a
/// transition with a suffix audit and for one with a full audit, in the dictionary and in the flush of the ledger.
fn test_transition_fields() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("tf{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    for ep in 0..6 { let t = d.append(&mk(ep, 40), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let prev = prev.unwrap(); let (mut tried, mut acc, mut kinds) = (0usize, 0usize, Vec::new());
    for suffix in [true, false] {
        let mut d1 = d.clone(); let t = d1.append(&mk(6, 3), suffix); let dg = d1.digest(); assert!(dict::verify_transition(&p, Some(&prev), &dg, &t) && t.audit.full != suffix);
        let honest = (t.target, t.audit.start, t.audit.full, t.batch_logn); kinds.push(format!("{} audit: target {} start {} batch 2^{}", if t.audit.full { "full" } else { "suffix" }, t.target, t.audit.start, t.batch_logn));
        let mut t = t;
        for target in 0..p.g + 3 { for start in 0..p.g + 3 { for full in [false, true] { for bl in [honest.3, honest.3 + p.a, honest.3.saturating_sub(p.a), 0, 1] {
            if (target, start, full, bl) == honest { continue; }
            t.target = target; t.audit.start = start; t.audit.full = full; t.batch_logn = bl; tried += 1; let ok = dict::verify_transition(&p, Some(&prev), &dg, &t); acc += ok as usize;
            if ok && std::env::var("FOLDLOG_SHOW").is_ok() { eprintln!("dict accepted: honest {:?} mutated {:?}", honest, (target, start, full, bl)); }
        } } } }
    }
    // the same for a flush of the ledger (both audit kinds)
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let (mut ftried, mut facc) = (0usize, 0usize);
    {
        use ledger::*; let (tb, m, logb) = (40usize, 120usize, 5usize); let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb); let mut seen = 0;
        for ep in 0..40 {
            let items: Vec<(Vec<u8>, Vec<u8>)> = (0..30).map(|k| (format!("tfl-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
            let before = aud.clone(); let mut msg = srv.append(&items);
            if msg.flush.is_some() && seen < 4 {
                seen += 1; let (t0, nd) = msg.flush.take().unwrap(); let honest = (t0.target, t0.audit.start, t0.audit.full, t0.batch_logn); let mut t = t0;
                for target in 0..p.g + 2 { for start in 0..p.g + 2 { for full in [false, true] { for bl in [0usize, 3, 5] {
                    if (target, start, full, bl) == honest { continue; }
                    t.target = target; t.audit.start = start; t.audit.full = full; t.batch_logn = bl; ftried += 1;
                    let m2 = EpochMsg { tags: msg.tags.clone(), roots: msg.roots.clone(), flush: Some((t, nd.clone())), cut: msg.cut, kept: msg.kept.clone() };
                    let ok = before.clone().step(&m2).is_some(); facc += ok as usize; t = m2.flush.unwrap().0;
                    if ok && std::env::var("FOLDLOG_SHOW").is_ok() { eprintln!("flush accepted: honest {:?} mutated {:?}", honest, (target, start, full, bl)); }
                } } } }
                t.target = honest.0; t.audit.start = honest.1; t.audit.full = honest.2; t.batch_logn = honest.3; msg.flush = Some((t, nd));
            }
            assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
        }
        assert!(seen >= 2);
    }
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
    println!("transition fields: {} | every other combination of (target, audit start, audit kind, batch size): tried={} accepted={} | the same for {} flushes of the ledger: tried={} accepted={}", kinds.join("; "), tried, acc, 4, ftried, facc);
}
/// Transitions of the dictionary and flushes of the ledger, honest and damaged, with the Rust verifiers' verdicts, for the independent
/// Python implementation of the auditor (`verify_audit.py`).  usage: auditexport FILE
fn je(e: &gf::E) -> String { format!("{:?}", e.0) }
fn jes(v: &[gf::E]) -> String { format!("[{}]", v.iter().map(|e| format!("{:?}", e.0)).collect::<Vec<_>>().join(",")) }
fn jhs(v: &[[u8; 32]]) -> String { format!("[{}]", v.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(",")) }
/// Epoch messages of several ledger servers (flushes, kept positions, proofs published some epochs after the cut) and tampered variants
/// of every message, each with what the Rust auditor answers (the digest it reaches, or a reject), for the independent Python
/// implementation of the ledger auditor (`verify_ledger_audit.py`).  usage: ledgerauditexport FILE
fn ledger_audit_export(file: &str) {
    use ledger::*; use std::sync::atomic::Ordering::Relaxed;
    table::LIMBS.store(1, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 8, b: 4 }; let tb = 40usize; let one = gf::E::ONE;
    let jld = |d: &LDigest| format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size,
        d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, hx(h))).collect::<Vec<_>>().join(","), hx(&d.pend_root), hx(&d.ph), d.index.as_ref().map(|x| jdigest(x)).unwrap_or("null".into()));
    let hexs = |b: &[u8]| b.iter().map(|x| format!("{:02x}", x)).collect::<String>();
    // `same`: the flush part is the one of the untampered message and is not written again
    let jmsg = |m: &EpochMsg, same: bool| format!("{{\"tags\":\"{}\",\"roots\":{},\"flush\":{},\"cut\":{},\"kept\":{:?}}}", hexs(&m.tags), jhs(&m.roots),
        if same && m.flush.is_some() { "\"same\"".to_string() } else { m.flush.as_ref().map(|(t, d)| format!("{{\"t\":{},\"digest\":{}}}", jtrans(t), jdigest(d))).unwrap_or("null".into()) }, m.cut, m.kept);
    let copy_t = |t: &dict::Transition| dict::Transition { target: t.target, batch_logn: t.batch_logn, batch_root: t.batch_root, batch_pin: t.batch_pin, merge: t.merge.clone(), audit: dict::Audit { start: t.audit.start, full: t.audit.full, paths: t.audit.paths.clone(), multi_bytes: t.audit.multi_bytes } };
    let copy = |m: &EpochMsg| EpochMsg { tags: m.tags.clone(), roots: m.roots.clone(), flush: m.flush.as_ref().map(|(t, d)| (copy_t(t), d.clone())), cut: m.cut, kept: m.kept.clone() };
    // (label, kind of change; None = not applicable); the bool says whether the flush part was changed
    let tamper = |k: usize, m: &mut EpochMsg, aud: &Auditor, saved: &Option<EpochMsg>| -> Option<(&'static str, bool)> {
        let has = m.flush.is_some(); let pending_below = |cut: u64, kept: &[u64]| aud.list.iter().map(|x| x.1).find(|x| *x < cut && !kept.contains(x));
        Some(match k {
            0 => { if m.tags.len() <= 5 { return None; } let n = m.tags.len(); m.tags[n - 1] ^= 1; ("tags: last byte changed", false) }
            1 => { m.tags.push(0); ("tags: one more byte", false) }
            2 => { if m.tags.len() <= 5 { return None; } m.tags.pop(); ("tags: last byte missing", false) }
            3 => { m.tags[0] ^= 1; ("tags: count field changed", false) }
            4 => { m.tags[4] ^= 1; ("tags: split field changed", false) }
            5 => { let mut v = ef_decode(&m.tags, tb)?; if v.is_empty() { return None; } v[0] ^= 1 << 7; v.sort_unstable(); m.tags = ef_encode(&v, tb); ("tags: canonical encoding of a list with one other tag", false) }
            6 => { m.roots.pop()?; ("block roots: one missing", false) }
            7 => { m.roots.first_mut()?[0] ^= 1; ("block roots: one changed", false) }
            8 => { m.roots.push([7u8; 32]); ("block roots: one more", false) }
            9 => { m.cut += 1; ("cut raised by one", false) }
            10 => { m.cut = m.cut.wrapping_sub(1); ("cut lowered by one", false) }
            11 => { if has { return None; } m.cut = 1; ("cut given without a flush", false) }
            12 => { if has { return None; } m.kept = vec![0]; ("kept positions given without a flush", false) }
            13 => { m.kept.pop()?; ("kept: one position removed", false) }
            14 => { if !has { return None; } let x = pending_below(m.cut, &m.kept)?; m.kept.push(x); m.kept.sort_unstable(); ("kept: one more pending position", false) }
            15 => { let x = *m.kept.last()?; m.kept.push(x); ("kept: one position twice", false) }
            16 => { if !has { return None; } let pend: std::collections::HashSet<u64> = aud.list.iter().map(|x| x.1).collect(); let x = (0..m.cut.min(aud.size as u64)).find(|x| !pend.contains(x))?; m.kept.push(x); m.kept.sort_unstable(); m.kept.dedup(); ("kept: a position that is not pending", false) }
            17 => { if !has { return None; } m.flush = None; ("flush proof left out, cut and kept positions still given", true) }
            18 => { let t = &mut m.flush.as_mut()?.0; t.target ^= 1; ("flush: target level changed", true) }
            19 => { m.flush.as_mut()?.0.batch_logn = 3; ("flush: size field of the absent batch table set", true) }
            20 => { m.flush.as_mut()?.1.epoch += 1; ("flush: new index digest with another epoch number", true) }
            21 => { m.flush.as_mut()?.1.fin[0].0[0] ^= 1; ("flush: final polynomial of the new chain changed", true) }
            22 => { m.flush.as_mut()?.0.merge.queries.pop()?; ("flush: one query of the merge proof missing", true) }
            23 => { let t = &mut m.flush.as_mut()?.0; let pth = t.audit.paths.iter_mut().find(|x| !x.ops.is_empty())?; pth.ops[0].0[0].0[1] ^= 1; ("flush: opened coset of the chain audit changed", true) }
            24 => { let d = &mut m.flush.as_mut()?.1; let i = (0..d.pins.len()).find(|i| d.pins[*i].is_some())?; d.pins[i] = d.pins[i].map(|v| v.add(one)); ("flush: pin of a table in the new index digest changed", true) }
            25 => { let d = &mut m.flush.as_mut()?.1; let top = d.top()?; if top == 0 { return None; } d.lpins[top] = d.lpins[top].add(one); ("flush: layer pin in the new index digest changed", true) }
            26 => { if has { return None; } let s = saved.as_ref()?; let (t, d) = s.flush.as_ref()?; m.flush = Some((copy_t(t), d.clone())); m.cut = s.cut; m.kept = s.kept.clone(); ("flush proof of an earlier epoch sent again", true) }
            27 => { let t = &mut m.flush.as_mut()?.0; t.audit.full = !t.audit.full; ("flush: kind of the chain audit changed", true) }
            28 => { m.flush.as_mut()?.0.merge.aux_root[5] ^= 1; ("flush: root of the helper columns changed", true) }
            _ => return None,
        })
    };
    // labels whose tags agree in the low j0 bits (the slot of the smallest level): flushes of such labels leave tags pending
    let mask = (1u64 << p.j0) - 1; let want = tag_of(&label_hash(b"user-0"), tb) & mask;
    let pool: Vec<Vec<u8>> = (0u64..).map(|i| format!("user-{}", i).into_bytes()).filter(|l| tag_of(&label_hash(l), tb) & mask == want).take(200).collect();
    let mut runs: Vec<String> = Vec::new(); let (mut n_step, mut n_t, mut n_acc, mut n_flush, mut n_kept) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for (name, m, logb, lag, per, epochs, collide) in [("plain", 70usize, 4usize, 0u64, 25usize, 16usize, false), ("proof published two epochs after the cut", 60, 4, 2, 20, 16, false), ("labels that share a slot of the smallest level", 6, 4, 0, 3, 22, true)] {
        let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb); let mut steps: Vec<String> = Vec::new(); let mut saved: Option<EpochMsg> = None; let mut used = 0usize;
        for ep in 0..epochs {
            let items: Vec<(Vec<u8>, Vec<u8>)> = (0..per).map(|k| { let l = if collide && (ep * per + k) % 4 != 3 { used += 1; pool[used - 1].clone() } else { format!("{}-{}-{}", name.len(), ep, k).into_bytes() }; (l, b"v".to_vec()) }).collect();
            let msg = srv.append(&items); let mut tam: Vec<String> = Vec::new();
            for k in 0..29 {
                let mut m2 = copy(&msg); let (what, changed) = match tamper(k, &mut m2, &aud, &saved) { Some(x) => x, None => continue };
                let r = aud.clone().step(&m2); n_t += 1; n_acc += r.is_some() as usize;
                tam.push(format!("{{\"what\":\"{}\",\"msg\":{},\"rust\":{}}}", what, jmsg(&m2, !changed), r.as_ref().map(|d| jld(d)).unwrap_or("null".into())));
            }
            let r = aud.step(&msg).expect("honest message"); assert!(r.same(&srv.digest())); n_step += 1;
            if msg.flush.is_some() { n_flush += 1; n_kept += (!msg.kept.is_empty()) as usize; saved = Some(copy(&msg)); }
            steps.push(format!("{{\"msg\":{},\"rust\":{},\"tampered\":[{}]}}", jmsg(&msg, false), jld(&r), tam.join(",")));
        }
        runs.push(format!("{{\"name\":\"{}\",\"logb\":{},\"steps\":[\n{}\n]}}", name, logb, steps.join(",\n")));
    }
    table::LIMBS.store(4, Relaxed);
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"tb\":{},\"max_blocks_log\":{},\"runs\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, tb, MAX_BLOCKS_LOG.load(Relaxed), runs.join(",\n"));
    std::fs::write(file, out).expect("write");
    println!("wrote {}: {} epoch messages of 3 servers ({} with a flush, {} of them with kept positions) and {} tampered messages ({} accepted by the Rust auditor, each with the digest it then holds)", file, n_step, n_flush, n_kept, n_t, n_acc);
}
/// Skip proofs (the inclusion mode of the multiset argument) between aligned digests of a dictionary run, intact and with one change
/// each, with the verdict of `dict::verify_span`, for the independent Python implementation (`verify_audit.py spans FILE`).
/// usage: spanexport FILE
fn span_export(file: &str) {
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 8, b: 4 }; let one = gf::E::ONE;
    let sizes = [40usize, 35, 0, 45, 30, 6, 0, 0, 40, 25, 45, 3, 30, 0, 40, 20];
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("sp{}-{}", ep, k).into_bytes(), format!("v{}", ep).into_bytes())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let (mut snaps, mut digs) = (Vec::new(), Vec::new());
    for (ep, n) in sizes.iter().enumerate() { let t = d.append(&mk(ep, *n), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg); }
    let jspan = |sp: &dict::Span| format!("{{\"t\":{},\"proof\":{}}}", sp.t, sp.proof.as_ref().map(|m| jmerge(m)).unwrap_or("null".into()));
    let damage = |k: usize, sp: &mut dict::Span, old: &mut dict::Digest, new: &mut dict::Digest, r: usize| -> Option<&'static str> {
        if k == 0 { return Some("intact"); }
        if k == 7 { sp.t += 1; return Some("level field raised"); }
        if k == 8 { if sp.t == 0 { return None; } sp.t -= 1; return Some("level field lowered"); }
        if k == 15 { let len = new.epoch - old.epoch; if old.epoch < len { return None; } old.epoch -= len; return Some("earlier digest given another epoch number"); }
        if k == 16 { let i = (0..=sp.t.min(new.pins.len() - 1)).rev().find(|i| new.pins[*i].is_some())?; new.pins[i] = new.pins[i].map(|v| v.add(one)); return Some("later digest: pin of a table at or below the level field changed"); }
        if k == 17 { let i = (sp.t + 1..new.roots.len()).find(|i| new.roots[*i].is_some())?; new.roots[i].as_mut().unwrap()[2] ^= 1; return Some("later digest: root of a table above the level field changed"); }
        if k == 26 { let i = (0..=sp.t.min(old.pins.len() - 1)).rev().find(|i| old.pins[*i].is_some())?; old.pins[i] = old.pins[i].map(|v| v.add(one)); return Some("earlier digest: pin of a table at or below the level field changed"); }
        if k == 27 { if sp.proof.is_none() { sp.proof = None; return None; } sp.proof = None; return Some("proof left out"); }
        let m = sp.proof.as_mut()?; let nt = m.tabs.len(); let n = r % nt; let outs: Vec<usize> = (0..nt).filter(|i| m.tabs[*i].mult_root.is_some()).collect(); let ins: Vec<usize> = (0..nt).filter(|i| m.tabs[*i].mult_root.is_none()).collect();
        let o = *outs.get(r % outs.len().max(1))?; let qn = r % m.queries.len();
        Some(match k {
            1 => { let j = r % m.tabs[o].ev_m.len(); m.tabs[o].ev_m[j].0[r % 3] ^= 1; "value of a multiplicity column at z changed" }
            2 => { m.tabs[o].mult_root.as_mut().unwrap()[3] ^= 1; "root of the multiplicity columns changed" }
            3 => { m.tabs[o].mult_pin = m.tabs[o].mult_pin.map(|v| v.add(one)); "pin of the multiplicity columns changed" }
            4 => { m.tabs[o].mult_pin = None; "pin of the multiplicity columns left out" }
            5 => { let x = m.queries[qn].rows.iter_mut().flat_map(|rs| rs.iter_mut()).find(|x| !x.mult.is_empty())?; let j = r % x.mult.len(); x.mult[j] ^= 1; "opened row of the multiplicity columns changed" }
            6 => { let x = m.queries[qn].rows.iter_mut().flat_map(|rs| rs.iter_mut()).find(|x| !x.pmu.is_empty())?; let j = r % x.pmu.len(); x.pmu[j][1] ^= 1; "authentication path of the multiplicity columns changed" }
            9 => { let j = r % m.tabs[n].ev_main.len(); m.tabs[n].ev_main[j].0[0] ^= 1; "value of a table column at z changed" }
            10 => { let j = r % m.tabs[n].ev_w.len(); m.tabs[n].ev_w[j].0[1] ^= 1; "value of a helper column at z changed" }
            11 => { m.tabs[n].ev_q.0[2] ^= 1; "value of the quotient at z changed" }
            12 => { m.tabs[n].w0.0[0] ^= 1; "claimed sum of the helper columns changed" }
            13 => { m.queries.pop(); "one query missing" }
            14 => { let j = r % m.fin.len(); m.fin[j].0[1] ^= 1; "final polynomial changed" }
            18 => { m.aux_root[0] ^= 1; "root of the helper columns changed" }
            19 => { m.q_root[0] ^= 1; "root of the quotient changed" }
            20 => { let x = m.queries[qn].rows.iter_mut().flat_map(|rs| rs.iter_mut()).next()?; let j = r % x.main.len(); x.main[j] ^= 1; "opened table row changed" }
            22 => { let j = r % m.queries[qn].pa.len(); m.queries[qn].pa[j][0] ^= 1; "path of the helper commitment changed" }
            23 => { if m.groots.len() < 2 { return None; } let j = 1 + r % (m.groots.len() - 1); m.groots[j][4] ^= 1; "root of a fold layer changed" }
            24 => { let i = *ins.first()?; m.tabs[i].mult_root = Some([3u8; 32]); "an earlier table given a multiplicity commitment" }
            25 => { m.tabs[o].ev_m.push(gf::E::ZERO); "one more value of a multiplicity column" }
            _ => return None,
        })
    };
    let mut cases: Vec<String> = Vec::new(); let (mut acc, mut rej, mut nspan) = (0usize, 0usize, 0usize);
    for (s, e) in [(8usize, 16usize), (4, 8), (12, 16), (2, 4), (6, 8), (14, 16), (15, 16), (10, 12), (1, 2)] {
        let x = d_at(&snaps, e - 1); let sp0 = x.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[e - 1]), false); assert!(dict::verify_span(&p, &digs[s - 1], &digs[e - 1], &sp0)); nspan += 1;
        let base = (jdigest(&digs[s - 1]), jdigest(&digs[e - 1]), jspan(&sp0));
        for k in 0..28 { for rep in 0..(if k == 0 { 1 } else { 2 }) {
            let (mut sp, mut o2, mut n2) = (dict::Span { t: sp0.t, proof: sp0.proof.clone() }, digs[s - 1].clone(), digs[e - 1].clone()); let r = 1 + 7919 * (3 * k + rep + s);
            let what = match damage(k, &mut sp, &mut o2, &mut n2, r) { Some(w) => w, None => continue };
            let js = (jdigest(&o2), jdigest(&n2), jspan(&sp)); if k != 0 && js == base { continue; }
            let ok = dict::verify_span(&p, &o2, &n2, &sp); if ok { acc += 1; } else { rej += 1; }
            cases.push(format!("{{\"what\":\"{}\",\"old\":{},\"new\":{},\"span\":{},\"rust\":{}}}", what, js.0, js.1, js.2, ok));
        } }
        // the attack of section 3.6: one unmatched new cell marked as matched (the prover's own checks are switched off)
        let mut y = d_at(&snaps, e - 1); y.strict = false; let spf = y.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[e - 1]), true); let ok = dict::verify_span(&p, &digs[s - 1], &digs[e - 1], &spf);
        let js = jspan(&spf); if js != base.2 { if ok { acc += 1; } else { rej += 1; } cases.push(format!("{{\"what\":\"one new cell marked as matched by an old one\",\"old\":{},\"new\":{},\"span\":{},\"rust\":{}}}", base.0, base.1, js, ok)); }
    }
    // full audits of the lookup chain of single digests (what a party that skipped epochs checks before reading), intact and damaged
    let mut audits: Vec<String> = Vec::new(); let (mut facc, mut frej) = (0usize, 0usize);
    let jaudit = |a: &dict::Audit| format!("{{\"start\":{},\"full\":{},\"paths\":[{}]}}", a.start, a.full, a.paths.iter().map(|x| jpath(x)).collect::<Vec<_>>().join(","));
    for e in [16usize, 8, 5, 1] {
        let mut x = d_at(&snaps, e - 1); x.rebuild_chain(None); assert!(x.digest().fin == digs[e - 1].fin && x.digest().groots == digs[e - 1].groots); let top = digs[e - 1].top().unwrap();
        for k in 0..12 { for rep in 0..(if k == 0 { 1 } else { 2 }) {
            let mut a = x.audit(top, true); let mut dg = digs[e - 1].clone(); let r = 1 + 104729 * (2 * k + rep + e); let np = a.paths.len(); let pn = r % np;
            let what = match k {
                0 => "intact",
                1 => { if a.paths[pn].ops.is_empty() { continue; } let l = r % a.paths[pn].ops.len(); let j = r % a.paths[pn].ops[l].0.len(); a.paths[pn].ops[l].0[j].0[0] ^= 1; "opened coset changed" }
                2 => { let rows: Vec<usize> = (0..a.paths[pn].rows.len()).filter(|i| a.paths[pn].rows[*i].is_some()).collect(); let i = rows[r % rows.len()]; let row = &mut a.paths[pn].rows[i].as_mut().unwrap().0; let j = r % row.len(); row[j] ^= 1; "opened table row changed" }
                3 => { a.paths.pop(); "one path missing" }
                4 => { if np < 2 { continue; } a.paths.swap(0, 1); "two paths exchanged" }
                5 => { if top == 0 { continue; } dg.lpins[1 + r % top] = dg.lpins[1 + r % top].add(one); "digest: layer pin changed" }
                6 => { let j = r % dg.fin.len(); dg.fin[j].0[2] ^= 1; "digest: final polynomial changed" }
                7 => { let i = (0..=top).filter(|i| dg.pins[*i].is_some()).nth(r % dg.pins.iter().flatten().count()).unwrap(); dg.pins[i] = dg.pins[i].map(|v| v.add(one)); "digest: table pin changed" }
                8 => { a.full = false; "audit marked as a suffix audit" }
                9 => { if top == 0 { continue; } a.start -= 1; "start layer lowered" }
                10 => { if top == 0 { continue; } dg.groots[1 + r % top][0] ^= 1; "digest: root of a chain layer changed" }
                _ => { let rows: Vec<usize> = (0..a.paths[pn].rows.len()).filter(|i| a.paths[pn].rows[*i].is_some()).collect(); let i = rows[r % rows.len()]; a.paths[pn].rows[i] = None; "opened table row left out" }
            };
            let js = (jdigest(&dg), jaudit(&a)); if k != 0 && js == (jdigest(&digs[e - 1]), jaudit(&x.audit(top, true))) { continue; }
            let ok = dict::verify_full_audit(&p, &dg, &a); if ok { facc += 1; } else { frej += 1; }
            audits.push(format!("{{\"what\":\"{}\",\"digest\":{},\"audit\":{},\"rust\":{}}}", what, js.0, js.1, ok));
        } }
    }
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"limbs\":4,\"cases\":[\n{}\n],\"audits\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, cases.join(",\n"), audits.join(",\n"));
    std::fs::write(file, out).expect("write");
    println!("wrote {}: {} skip proofs over {} intervals ({} accepted by the Rust verifier, {} rejected) and {} full audits of single digests ({} accepted, {} rejected)", file, cases.len(), nspan, acc, rej, audits.len(), facc, frej);
}
/// JSON of a merge proof and of a transition, for the independent Python auditors
fn jmerge(m: &merge::MergeProof) -> String { format!("{{\"tabs\":[{}],\"aux_root\":\"{}\",\"q_root\":\"{}\",\"groots\":{},\"fin\":{},\"queries\":[{}]}}",
        m.tabs.iter().map(|t| format!("{{\"ev_main\":{},\"ev_w\":{},\"ev_q\":{},\"w0\":{},\"mult_root\":{},\"mult_pin\":{},\"ev_m\":{}}}", jes(&t.ev_main), jes(&t.ev_w), je(&t.ev_q), je(&t.w0),
            t.mult_root.map(|h| format!("\"{}\"", hx(&h))).unwrap_or("null".into()), t.mult_pin.map(|e| je(&e)).unwrap_or("null".into()), jes(&t.ev_m))).collect::<Vec<_>>().join(","),
        hx(&m.aux_root), hx(&m.q_root), jhs(&m.groots), jes(&m.fin),
        m.queries.iter().map(|q| format!("{{\"pa\":{},\"pq\":{},\"ops\":[{}],\"rows\":[{}]}}", jhs(&q.pa), jhs(&q.pq), q.ops.iter().map(|(c, pt)| format!("{{\"coset\":{},\"path\":{}}}", jes(c), jhs(pt))).collect::<Vec<_>>().join(","),
            q.rows.iter().map(|rs| format!("[{}]", rs.iter().map(|r| format!("{{\"main\":{:?},\"pm\":{},\"aux\":{:?},\"q\":{:?},\"mult\":{:?},\"pmu\":{}}}", r.main, jhs(&r.pm), r.aux, r.q, r.mult, jhs(&r.pmu))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",")) }
fn jtrans(t: &dict::Transition) -> String { format!("{{\"target\":{},\"batch_logn\":{},\"batch_root\":\"{}\",\"batch_pin\":{},\"merge\":{},\"audit\":{{\"start\":{},\"full\":{},\"paths\":[{}]}}}}", t.target, t.batch_logn, hx(&t.batch_root), je(&t.batch_pin), jmerge(&t.merge),
        t.audit.start, t.audit.full, t.audit.paths.iter().map(|p| jpath(p)).collect::<Vec<_>>().join(",")) }
fn audit_export(file: &str, par: &[String]) {
    use std::sync::atomic::Ordering::Relaxed;
    let copy = |t: &dict::Transition| dict::Transition { target: t.target, batch_logn: t.batch_logn, batch_root: t.batch_root, batch_pin: t.batch_pin, merge: clone_merge(&t.merge), audit: dict::Audit { start: t.audit.start, full: t.audit.full, paths: t.audit.paths.clone(), multi_bytes: t.audit.multi_bytes } };
    let one = gf::E::ONE; let nonc = |v: u64| if v < u64::MAX - gf::P { v + gf::P } else { v ^ 1 };
    // every way of damaging a transition (or the digests around it) that the list below knows; returns a label, or None if not applicable
    let damage = |k: usize, t: &mut dict::Transition, old: &mut Option<dict::Digest>, new: &mut dict::Digest, r: usize| -> Option<&'static str> {
        let nt = t.merge.tabs.len(); let n = r % nt; let nq = t.merge.queries.len(); let qn = r % nq; let top = new.top().unwrap();
        let lv = (r / 7) % t.merge.queries[qn].rows.len(); let has = !t.merge.queries[qn].rows[lv].is_empty(); let ri = if has { (r / 3) % t.merge.queries[qn].rows[lv].len() } else { 0 };
        Some(match k {
            0 => "intact",
            1 => { let j = r % t.merge.tabs[n].ev_main.len(); t.merge.tabs[n].ev_main[j].0[r % 3] ^= 1; "merge: value of a table column at z changed" }
            2 => { let j = r % t.merge.tabs[n].ev_w.len(); t.merge.tabs[n].ev_w[j].0[0] ^= 1; "merge: value of a helper column at z changed" }
            3 => { t.merge.tabs[n].ev_q.0[1] ^= 1; "merge: value of the quotient at z changed" }
            4 => { t.merge.tabs[n].w0.0[0] ^= 1; "merge: claimed sum of the helper columns changed" }
            5 => { t.merge.aux_root[3] ^= 1; "merge: root of the helper columns changed" }
            6 => { t.merge.q_root[3] ^= 1; "merge: root of the quotient changed" }
            7 => { let j = r % t.merge.fin.len(); t.merge.fin[j].0[2] ^= 1; "merge: final polynomial changed" }
            8 => { if t.merge.groots.len() < 2 { return None; } let j = 1 + r % (t.merge.groots.len() - 1); t.merge.groots[j][1] ^= 1; "merge: root of a fold layer changed" }
            9 => { t.merge.groots[0] = [7u8; 32]; "merge: unused root of layer 0 set" }
            10 => { if !has { return None; } let x = &mut t.merge.queries[qn].rows[lv][ri]; let j = r % x.main.len(); x.main[j] ^= 1; "merge: opened table row changed" }
            11 => { if !has { return None; } let x = &mut t.merge.queries[qn].rows[lv][ri]; let j = r % x.aux.len(); x.aux[j] ^= 1; "merge: opened helper row changed" }
            12 => { if !has { return None; } let x = &mut t.merge.queries[qn].rows[lv][ri]; x.q[r % 3] ^= 1; "merge: opened quotient row changed" }
            13 => { if !has { return None; } match r % 3 { 0 => { let x = &mut t.merge.queries[qn].rows[lv][ri]; let j = r % x.pm.len(); x.pm[j][0] ^= 1; } 1 => { let x = &mut t.merge.queries[qn]; let j = r % x.pa.len(); x.pa[j][0] ^= 1; } _ => { let x = &mut t.merge.queries[qn]; let j = r % x.pq.len(); x.pq[j][0] ^= 1; } } "merge: authentication path of an opened row changed" }
            14 => { if t.merge.queries[qn].ops.is_empty() { return None; } let l = r % t.merge.queries[qn].ops.len(); let j = r % t.merge.queries[qn].ops[l].0.len(); t.merge.queries[qn].ops[l].0[j].0[0] ^= 1; "merge: opened coset of a fold layer changed" }
            15 => { if t.merge.queries[qn].ops.is_empty() { return None; } let l = r % t.merge.queries[qn].ops.len(); if t.merge.queries[qn].ops[l].1.is_empty() { return None; } let j = r % t.merge.queries[qn].ops[l].1.len(); t.merge.queries[qn].ops[l].1[j][2] ^= 1; "merge: authentication path of a coset changed" }
            16 => { if nq < 2 { return None; } t.merge.queries.swap(0, 1); "merge: two queries swapped" }
            17 => { t.merge.queries.pop(); "merge: one query missing" }
            18 => { t.batch_pin = t.batch_pin.add(one); "pin of the batch table changed" }
            19 => { t.batch_root[4] ^= 1; "root of the batch table changed" }
            20 => { t.batch_logn += 2; "size of the batch table changed" }
            21 => { t.target = if r % 2 == 0 { t.target + 1 } else { t.target.wrapping_sub(1) }; "target level changed" }
            22 => { t.audit.start = if r % 2 == 0 { t.audit.start + 1 } else { t.audit.start.wrapping_sub(1) }; "start layer of the chain audit changed" }
            23 => { t.audit.full = !t.audit.full; "kind of the chain audit changed" }
            24 => { let pn = r % t.audit.paths.len(); let rows: Vec<usize> = (0..t.audit.paths[pn].rows.len()).filter(|i| t.audit.paths[pn].rows[*i].is_some()).collect(); if rows.is_empty() { return None; } let i = rows[r % rows.len()]; let x = &mut t.audit.paths[pn].rows[i].as_mut().unwrap().0; let j = r % x.len(); x[j] ^= 1; "chain audit: opened table row changed" }
            25 => { let pn = r % t.audit.paths.len(); if t.audit.paths[pn].ops.is_empty() { return None; } let l = r % t.audit.paths[pn].ops.len(); let j = r % t.audit.paths[pn].ops[l].0.len(); t.audit.paths[pn].ops[l].0[j].0[1] ^= 1; "chain audit: opened coset changed" }
            26 => { let pn = r % t.audit.paths.len(); if t.audit.paths[pn].ops.is_empty() { return None; } let l = r % t.audit.paths[pn].ops.len(); if t.audit.paths[pn].ops[l].1.is_empty() { return None; } let j = r % t.audit.paths[pn].ops[l].1.len(); t.audit.paths[pn].ops[l].1[j][7] ^= 1; "chain audit: authentication path changed" }
            27 => { t.audit.paths.pop(); "chain audit: one path missing" }
            28 => { let i = (0..=t.target.min(top)).rev().find(|i| new.pins[*i].is_some())?; new.pins[i] = new.pins[i].map(|v| v.add(one)); "new digest: pin of a rewritten table changed" }
            29 => { let i = (t.target + 1..=top).find(|i| new.pins[*i].is_some())?; new.pins[i] = new.pins[i].map(|v| v.add(one)); "new digest: pin of an untouched table changed" }
            30 => { if top == 0 { return None; } let i = 1 + r % top; new.lpins[i] = new.lpins[i].add(one); "new digest: layer pin changed" }
            31 => { let j = r % new.fin.len(); new.fin[j].0[0] ^= 1; "new digest: final polynomial of the chain changed" }
            32 => { if top == 0 { return None; } let i = 1 + r % top; new.groots[i][5] ^= 1; "new digest: root of a chain layer changed" }
            33 => { let i = (0..=top).filter(|i| new.roots[*i].is_some()).nth(r % new.roots.iter().flatten().count())?; new.roots[i].as_mut().unwrap()[6] ^= 1; "new digest: table root changed" }
            34 => { new.epoch += 1; "new digest: epoch changed" }
            35 => { let o = old.as_mut()?; let ot = o.top()?; if ot == 0 { return None; } o.lpins[ot] = o.lpins[ot].add(one); "old digest: layer pin of the top layer changed" }
            36 => { let j = (0..t.merge.tabs[n].ev_main.len()).find(|j| t.merge.tabs[n].ev_main[*j].0[0] < u64::MAX - gf::P)?; t.merge.tabs[n].ev_main[j].0[0] += gf::P; "merge: second encoding of a value at z" }
            37 => { if !has { return None; } let x = &mut t.merge.queries[qn].rows[lv][ri]; let j = (0..x.main.len()).find(|j| x.main[*j] < u64::MAX - gf::P)?; x.main[j] = nonc(x.main[j]); "merge: second encoding of an opened value" }
            38 => { t.merge.tabs[n].ev_m.push(gf::E::ZERO); "merge: multiplicity values present in equality mode" }
            39 => { t.merge.tabs[n].mult_pin = Some(gf::E::ZERO); "merge: multiplicity pin present in equality mode" }
            40 => { if !has { return None; } t.merge.queries[qn].rows[lv][ri].main.push(0); "merge: opened row too long" }
            41 => { let o = old.as_mut()?; let i = (t.target + 1..o.pins.len()).find(|i| o.pins[*i].is_some())?; o.pins[i] = o.pins[i].map(|v| v.add(one)); "old digest: pin of an untouched table changed" }
            42 => { new.lpins[0] = one; "new digest: unused layer pin of layer 0 set" }
            43 => { new.groots[0] = [9u8; 32]; "new digest: unused root of layer 0 set" }
            44 => { let j = new.fin.iter().position(|e| e.0[0] < u64::MAX - gf::P)?; new.fin[j].0[0] += gf::P; "new digest: second encoding of the final polynomial" }
            45 => { let o = old.as_mut()?; let i = (0..=t.target.min(o.roots.len() - 1)).find(|i| o.pins[*i].is_some())?; o.pins[i] = o.pins[i].map(|v| v.add(one)); "old digest: pin of a rewritten table changed" }
            // the audit shares its positions with the merge proof and takes the rows of the rewritten levels from it
            46 => { let pn = r % t.audit.paths.len(); let st = t.audit.start; let i = (0..=t.target.min(st)).rev().find(|i| new.roots[*i].is_some() && (*i < st || t.audit.full))?;
                    let tm = t.merge.groots.len() - 1; let ro = t.merge.queries[pn].rows[tm - i].last()?; t.audit.paths[pn].rows[st - i] = Some((ro.main.clone(), ro.pm.clone())); "chain audit: row of a rewritten level sent again" }
            47 => { let x = &mut t.merge.queries[qn].rows[lv]; if x.len() < 2 { return None; } x.swap(0, 1); "merge: opened rows of two tables of one size exchanged" }
            48 => { let x = &mut t.merge.queries[qn]; std::mem::swap(&mut x.pa, &mut x.pq); "merge: paths of the helper and quotient commitments exchanged" }
            49 => { let x = &mut t.merge.queries[qn]; if r % 2 == 0 { x.pa.push([0u8; 32]); } else { x.pq.pop(); } "merge: path of a mixed-size commitment has the wrong length" }
            50 => { let m = &mut t.merge; std::mem::swap(&mut m.aux_root, &mut m.q_root); "merge: roots of the helper and quotient commitments exchanged" }
            51 => { let x = &mut t.merge.queries[qn].rows[lv]; if x.len() < 2 { return None; } let a0 = x[0].aux.clone(); x[0].aux = x[1].aux.clone(); x[1].aux = a0; "merge: helper rows of two tables of one size exchanged" }
            _ => return None,
        })
    };
    let jold = |o: &Option<dict::Digest>| o.as_ref().map(|d| jdigest(d)).unwrap_or("null".into());
    let mut cases: Vec<String> = Vec::new(); let (mut acc, mut rej) = (0usize, 0usize);
    // ---- transitions of the dictionary (cells with four limbs), suffix and full audits
    table::LIMBS.store(4, Relaxed);
    // optional arguments RHO A J0 G B: another parameter set (the default is the one below)
    let ga = |k: usize, d: usize| par.get(k).map(|x| x.parse::<usize>().unwrap()).unwrap_or(d);
    let p = Params { rho: ga(0, 3), a: ga(1, 2), j0: ga(2, 3), g: ga(3, 5), q: 8, b: ga(4, 4) };
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("ax{}-{}", ep, k).into_bytes(), format!("v{}", ep).into_bytes())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let mut picked = 0;
    for ep in 0..14 {
        // epochs 6 and 11 have no updates (a transition with an empty batch table and target 0)
        let t = d.append(&mk(ep, if ep == 6 || ep == 11 { 0 } else if ep % 5 == 4 { 6 } else { 45 }), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
        if [0usize, 3, 4, 6, 9, 11, 13].contains(&ep) {
            picked += 1;
            for k in 0..52 { for rep in 0..(if k == 0 { 1 } else { 2 }) {
                let (mut t2, mut o2, mut n2) = (copy(&t), prev.clone(), dg.clone()); let r = 1 + 7919 * (k * 3 + rep + ep);
                let what = match damage(k, &mut t2, &mut o2, &mut n2, r) { Some(w) => w, None => continue };
                // a change that leaves every byte as it was is not a damaged case (e.g. two identical queries exchanged: the proof for an
                // epoch without updates opens an all-zero table, where every position looks the same)
                let js = (jold(&o2), jdigest(&n2), jtrans(&t2)); if k != 0 && js == (jold(&prev), jdigest(&dg), jtrans(&t)) { continue; }
                let (m, c) = dict::verify_parts(&p, o2.as_ref(), &n2, &t2); if m && c { acc += 1; } else { rej += 1; }
                cases.push(format!("{{\"kind\":\"transition\",\"limbs\":4,\"what\":\"{}\",\"old\":{},\"new\":{},\"t\":{},\"ext\":null,\"rust\":[{},{}]}}", what, js.0, js.1, js.2, m, c));
            } }
        }
        prev = Some(dg);
    }
    // ---- flushes of the ledger (cells with one limb, the verifier holds the inserted entries)
    table::LIMBS.store(1, Relaxed);
    {
        use ledger::*; let p2 = Params { g: p.g + 1, ..p }; let (tb, m, logb) = (40usize, 70usize, 4usize);
        let mut srv = Ledger::new(p2, tb, m, logb); let mut aud = Auditor::new(p2, tb, logb); let mut seen = 0;
        for ep in 0..40 {
            let items: Vec<(Vec<u8>, Vec<u8>)> = (0..25).map(|k| (format!("fl-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
            let msg = srv.append(&items);
            if let Some((t, nd)) = &msg.flush { if seen < 4 {
                seen += 1;
                // the entries the auditor computes for itself, exactly as Auditor::step does
                let tags = ef_decode(&msg.tags, tb).unwrap(); let keep: std::collections::HashSet<u64> = msg.kept.iter().cloned().collect();
                let its: Vec<(u64, u64, u64)> = tags.iter().enumerate().map(|(k, tg)| (*tg, (aud.size + k) as u64, aud.epoch + 1)).collect();
                let ext: Vec<Entry> = aud.list.iter().chain(its.iter()).filter(|x| x.1 < msg.cut && !keep.contains(&x.1)).map(cell).collect();
                let jext = format!("[{}]", ext.iter().map(|e| format!("[{},{},{},{},{}]", e.addr, e.lh[0], e.vh[0], e.epoch, e.seq)).collect::<Vec<_>>().join(","));
                for k in 0..58 { for rep in 0..(if k == 0 { 1 } else { 2 }) {
                    let (mut t2, mut o2, mut n2, mut jx) = (copy(t), aud.index.clone(), nd.clone(), jext.clone()); let r = 1 + 104729 * (k * 3 + rep + ep); let mut ext2 = ext.clone();
                    let what = if k < 52 { match damage(k, &mut t2, &mut o2, &mut n2, r) { Some(w) => w, None => continue } }
                               else if k == 52 { ext2.pop(); "flush: one of the verifier's entries missing" } else if k == 53 { let j = r % ext2.len(); ext2[j].vh[0] ^= 1; "flush: position in one of the verifier's entries changed" }
                               else if k == 54 { let j = r % ext2.len(); ext2[j].lh[0] ^= 1 << 35; "flush: tag of one of the verifier's entries changed" } else if k == 56 { let j = r % ext2.len(); ext2[j].seq += gf::P; "flush: sequence number of one of the verifier's entries written as its value plus p" } else if k == 57 { let j = r % ext2.len(); ext2[j].epoch += gf::P; "flush: epoch of one of the verifier's entries written as its value plus p" } else { let x = ext2[0].clone(); ext2.push(x); "flush: one of the verifier's entries twice" };
                    if k >= 52 { jx = format!("[{}]", ext2.iter().map(|e| format!("[{},{},{},{},{}]", e.addr, e.lh[0], e.vh[0], e.epoch, e.seq)).collect::<Vec<_>>().join(",")); }
                    if k != 0 && k < 52 && (jold(&o2), jdigest(&n2), jtrans(&t2)) == (jold(&aud.index), jdigest(nd), jtrans(t)) { continue; }
                    let ok = dict::verify_flush(&p2, o2.as_ref(), &n2, &ext2, &t2); if ok { acc += 1; } else { rej += 1; }
                    cases.push(format!("{{\"kind\":\"flush\",\"limbs\":1,\"g\":{},\"what\":\"{}\",\"old\":{},\"new\":{},\"t\":{},\"ext\":{},\"rust\":{}}}", p2.g, what, jold(&o2), jdigest(&n2), jtrans(&t2), jx, ok));
                } }
            } }
            assert!(aud.step(&msg).map(|dg| dg.same(&srv.digest())).unwrap_or(false));
        }
        assert!(seen >= 3);
    }
    table::LIMBS.store(4, Relaxed);
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"cases\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, cases.join(",\n"));
    std::fs::write(file, out).expect("write");
    println!("wrote {}: {} transitions and flushes ({} base dictionary transitions; {} accepted by the Rust verifiers, {} rejected)", file, cases.len(), picked, acc, rej);
}
/// a copy of a merge proof
fn clone_merge(m: &merge::MergeProof) -> merge::MergeProof { m.clone() }
/// Out-of-domain pins: wrong or changed pins must be rejected by auditors and readers; the full-audit policy must be enforced.
fn test_pins() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mk = |ep: usize, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("pin{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    for ep in 0..6 { let t = d.append(&mk(ep, 40), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let prev = prev.unwrap(); let one = gf::E::ONE;
    // a small epoch that leaves the upper levels alone, with a suffix audit
    let (d1, t1, dg1) = { let mut d1 = d.clone(); let t = d1.append(&mk(6, 3), true); let dg = d1.digest(); (d1, t, dg) };
    let top = dg1.top().unwrap(); assert!(t1.target < top && !t1.audit.full, "expected a suffix audit");
    let honest = dict::verify_transition(&p, Some(&prev), &dg1, &t1);
    let out_lvl = (0..=t1.target).rev().find(|i| dg1.roots[*i].is_some()).unwrap();
    let mut g = dg1.clone(); g.pins[out_lvl] = g.pins[out_lvl].map(|v| v.add(one)); let r_out = dict::verify_parts(&p, Some(&prev), &g, &t1);
    let mut g = dg1.clone(); g.pins[top] = g.pins[top].map(|v| v.add(one)); let r_up = dict::verify_transition(&p, Some(&prev), &g, &t1);
    let mut g = dg1.clone(); g.pins[out_lvl] = None; let r_none = dict::verify_transition(&p, Some(&prev), &g, &t1);
    // the batch table's pin travels with the transition: changing it, or sending a non-canonical one, must be rejected
    let one_more = |t: &dict::Transition, pin: gf::E| dict::Transition { target: t.target, batch_logn: t.batch_logn, batch_root: t.batch_root, batch_pin: pin, merge: clone_merge(&t.merge), audit: dict::Audit { start: t.audit.start, full: t.audit.full, paths: t.audit.paths.clone(), multi_bytes: t.audit.multi_bytes } };
    let bp_changed = dict::verify_parts(&p, Some(&prev), &dg1, &one_more(&t1, t1.batch_pin.add(one)));
    let bp_same = dict::verify_parts(&p, Some(&prev), &dg1, &one_more(&t1, t1.batch_pin));
    // skip proofs: the multiplicity commitment has a pin too
    let (mp_ok, mp_changed, mp_removed) = {
        let mut x = dict::Dict::new(p); let mut pv: Option<dict::Digest> = None; let mut snaps = Vec::new(); let mut digs = Vec::new();
        for ep in 0..8 { let t = x.append(&mk(ep, 30), true); let dg = x.digest(); assert!(dict::verify_transition(&p, pv.as_ref(), &dg, &t)); snaps.push(x.snapshot()); digs.push(dg.clone()); pv = Some(dg); }
        let mut sp = x.span_prove(&snaps[3], (&digs[3], &digs[7]), false); let ok = dict::verify_span(&p, &digs[3], &digs[7], &sp);
        let pf = sp.proof.as_mut().unwrap(); let k = pf.tabs.iter().position(|t| t.mult_pin.is_some()).expect("an output table with multiplicities");
        let keep = pf.tabs[k].mult_pin; pf.tabs[k].mult_pin = keep.map(|v| v.add(one)); let changed = dict::verify_span(&p, &digs[3], &digs[7], &sp);
        sp.proof.as_mut().unwrap().tabs[k].mult_pin = None; let removed = dict::verify_span(&p, &digs[3], &digs[7], &sp);
        (ok, changed, removed)
    };
    // readers: a digest whose pin differs from the one the chain was built with
    let lab = b"pin2-7".to_vec(); let pf = d1.lookup(&lab); let ok_l = dict::verify_lookup(&p, &dg1, &lab, &pf).map(|h| h.len());
    let mut bad_l = Vec::new(); for i in 0..p.g { if dg1.roots[i].is_none() { continue; } let mut g = dg1.clone(); g.pins[i] = g.pins[i].map(|v| v.add(one)); bad_l.push(dict::verify_lookup(&p, &g, &lab, &pf).is_some()); }
    // a server that publishes a wrong pin and builds every proof with it
    let (r_bad, l_bad) = { let mut d2 = d.clone(); d2.strict = false; d2.bad_pin = true; let t = d2.append(&mk(6, 3), true); let dg = d2.digest();
        (dict::verify_parts(&p, Some(&prev), &dg, &t), dict::verify_lookup(&p, &dg, &lab, &d2.lookup(&lab)).is_some()) };
    // exact degree in the lookup chain: a table whose top column has degree n (same values on the slots) must fail the chain audit too,
    // not only the merge proof, with and without layer pins
    let shifted = |lp_off: bool| { fri::LAYER_PINS_OFF.store(lp_off, std::sync::atomic::Ordering::Relaxed);
        let mut d0 = dict::Dict::new(p); let mut pv: Option<dict::Digest> = None;
        for ep in 0..6 { let t = d0.append(&mk(ep, 40), true); let dg = d0.digest(); assert!(dict::verify_transition(&p, pv.as_ref(), &dg, &t)); pv = Some(dg); }
        let ok = { let mut x = d0.clone(); let t = x.append(&mk(6, 400), true); dict::verify_transition(&p, pv.as_ref(), &x.digest(), &t) };
        let mut x = d0.clone(); x.strict = false; x.shift_deg = true; let t = x.append(&mk(6, 400), true); let dg = x.digest();
        let r = (ok, dict::verify_parts(&p, pv.as_ref(), &dg, &t), dict::verify_lookup(&p, &dg, &lab, &x.lookup(&lab)).is_some());
        fri::LAYER_PINS_OFF.store(false, std::sync::atomic::Ordering::Relaxed); r };
    let (sh_lp, sh_nolp) = (shifted(false), shifted(true));
    // layer pins: a changed layer pin is rejected by auditors and by readers; a reused layer must keep the pin it had in the old digest
    let (mut lp_aud, mut lp_look) = (Vec::new(), Vec::new());
    for i in 1..=top { let mut g = dg1.clone(); g.lpins[i] = g.lpins[i].add(one); lp_aud.push(dict::verify_transition(&p, Some(&prev), &g, &t1)); lp_look.push(dict::verify_lookup(&p, &g, &lab, &pf).is_some()); }
    let lp0 = { let mut g = dg1.clone(); g.lpins[0] = one; dict::verify_lookup(&p, &g, &lab, &pf).is_some() };
    let lp_old = { let mut o = prev.clone(); o.lpins[top] = o.lpins[top].add(one); dict::verify_transition(&p, Some(&o), &dg1, &t1) };
    let lp_len = { let mut g = dg1.clone(); g.lpins.pop(); dict::verify_lookup(&p, &g, &lab, &pf).is_some() };
    // policy with layer pins (the current protocol): suffix audits are accepted at any q, without the test override
    use std::sync::atomic::Ordering::Relaxed;
    dict::TOY.store(false, Relaxed); let with_lp = dict::suffix_allowed(&p) && dict::verify_transition(&p, Some(&prev), &dg1, &t1);
    // policy without layer pins (the protocol before them): suffix audits only from the unique-decoding bound on; below it a suffix
    // audit is refused and a full one accepted
    fri::LAYER_PINS_OFF.store(true, Relaxed);
    let auto_rule = !dict::suffix_allowed(&p) && dict::suffix_allowed(&Params { q: 121, ..p }) && !dict::suffix_allowed(&Params { q: 120, ..p });
    let (refused, full_ok, sfx_bytes, full_bytes) = {
        dict::TOY.store(true, Relaxed);
        let mut d0 = dict::Dict::new(p); let mut pv: Option<dict::Digest> = None;
        for ep in 0..6 { let t = d0.append(&mk(ep, 40), true); let dg = d0.digest(); assert!(dict::verify_transition(&p, pv.as_ref(), &dg, &t)); pv = Some(dg); }
        let pv = pv.unwrap(); let (ts, dgs) = { let mut x = d0.clone(); let t = x.append(&mk(6, 3), true); (t, x.digest()) }; assert!(!ts.audit.full && dict::verify_transition(&p, Some(&pv), &dgs, &ts));
        dict::TOY.store(false, Relaxed);
        let refused = !dict::verify_transition(&p, Some(&pv), &dgs, &ts);
        let (tf, dgf) = { let mut x = d0.clone(); let t = x.append(&mk(6, 3), true); (t, x.digest()) };
        (refused, tf.audit.full && dict::verify_transition(&p, Some(&pv), &dgf, &tf), ts.audit.bytes(), tf.audit.bytes())
    };
    fri::LAYER_PINS_OFF.store(false, Relaxed); dict::TOY.store(true, Relaxed);
    println!("pins: honest transition accepted={} | pin of a rewritten table changed (merge, chain audit)={:?} | pin of an untouched table changed={} | pin removed={} | lookup accepted with the right pins={:?}, with one pin changed (per level)={:?} | server publishes a wrong pin: (merge, chain audit)={:?}, lookup accepted={}",
        honest, r_out, r_up, r_none, ok_l, bad_l, r_bad, l_bad);
    println!("pins of single-use commitments: batch table pin unchanged (merge, chain audit)={:?}, changed={:?} | skip proof with its multiplicity pins accepted={}, one multiplicity pin changed={}, removed={}", bp_same, bp_changed, mp_ok, mp_changed, mp_removed);
    println!("exact degree in the lookup chain (a table column given degree n, values on the slots unchanged): with layer pins: honest accepted={} shifted (merge, chain audit)={:?} lookup accepted={} | without layer pins: honest accepted={} shifted (merge, chain audit)={:?} lookup accepted={}", sh_lp.0, sh_lp.1, sh_lp.2, sh_nolp.0, sh_nolp.1, sh_nolp.2);
    println!("layer pins: one layer pin changed in the digest: transition accepted (per layer)={:?} lookup accepted (per layer)={:?} | unused pin of layer 0 set: lookup accepted={} | pin of a reused layer differs from the old digest's: accepted={} | one pin missing: lookup accepted={} (all must be false) | suffix audit at q = 20 accepted without the test override={}",
        lp_aud, lp_look, lp0, lp_old, lp_len, with_lp);
    println!("audit policy without layer pins: suffix audits allowed exactly from q = 121 at rate 1/8={} | at q = 20 a suffix audit is refused={} and a full audit accepted={} (suffix audit {} bytes, full audit {} bytes)", auto_rule, refused, full_ok, sfx_bytes, full_bytes);
}
/// Key-transparency layer on top of the dictionary.  A user's j-th block of C updates lives under the derived label
/// "user\0j"; one fold path returns every entry of a block with its epoch stamp.  Readers probe blocks until one is not full.
/// usage: kt USERS_PER_EPOCH EPOCHS Q
fn kt(a: &[String]) {

    const C: usize = 4;
    let g = |i: usize| a[i].parse::<usize>().unwrap();
    let (k, epochs, q) = (g(0), g(1), g(2)); let gl = a.get(3).map(|s| s.parse::<usize>().unwrap()).unwrap_or(5); let p = Params { rho: 3, a: 3, j0: 4, g: gl, q, b: 4 };
    let derive = |u: usize, b: usize| -> Vec<u8> { format!("user{}\u{0}{}", u, b).into_bytes() };
    let vhash = |v: &[u8]| table::Entry::new(b"", v, 0, 0).vh;
    let mut rng = 0x1234_5678_9ABC_DEF1u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    let mut truth: Vec<Vec<(u64, Vec<u8>)>> = Vec::new();            // per user: (epoch, value)
    let mut digests: Vec<dict::Digest> = Vec::new(); let mut ok_t = 0;
    for ep in 1..=epochs as u64 {
        let mut items = Vec::new();
        for i in 0..k {
            // 55% new users, 45% updates with a heavy skew towards a few users
            let u = if truth.is_empty() || next() % 100 < 55 { truth.push(Vec::new()); truth.len() - 1 } else { let r = (next() % 1_000_000) as f64 / 1e6; ((truth.len() as f64) * r * r * r * r) as usize };
            let val = format!("key-{}-{}-{}", u, ep, i).into_bytes();
            items.push((derive(u, truth[u].len() / C), val.clone())); truth[u].push((ep, val));
        }
        let t = d.append(&items, true); let dg = d.digest(); ok_t += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; prev = Some(dg.clone()); digests.push(dg);
    }
    let dg = prev.unwrap();
    // reader: all entries of a user, by probing blocks; None if any proof is rejected or a block is over-full
    let read = |d: &dict::Dict, dg: &dict::Digest, u: usize| -> Option<(Vec<dict::Hit>, usize, usize)> {
        let (mut all, mut bytes, mut b) = (Vec::new(), 0usize, 0usize);
        loop { let pf = d.lookup(&derive(u, b)); bytes += pf.bytes(); let h = dict::verify_lookup(&p, dg, &derive(u, b), &pf)?; if h.len() > C { return None; }
            let full = h.len() == C; all.extend(h); b += 1; if !full { break; } }
        all.sort_by_key(|h| (h.epoch, h.seq)); Some((all, bytes, b))
    };
    let users = truth.len(); let maxv = truth.iter().map(|t| t.len()).max().unwrap();
    let (mut n, mut ok_latest, mut ok_hist, mut ok_past, mut ok_cons, mut bytes, mut probes, mut maxb, mut one_probe) = (0usize, 0, 0, 0, 0, 0usize, 0usize, 0usize, 0usize);
    let mut sample: Vec<usize> = (0..300).map(|_| (next() as usize) % users).collect(); sample.extend(0..20);     // the heaviest users are the low indices
    sample.push(users + 7);                                                                                        // a user that does not exist
    for &u in &sample {
        let (h, by, pr) = match read(&d, &dg, u) { Some(x) => x, None => continue }; n += 1; bytes += by; probes += pr; maxb = maxb.max(by); one_probe += (pr == 1) as usize;
        let tr: &[(u64, Vec<u8>)] = if u < users { &truth[u] } else { &[] };
        let same = h.len() == tr.len() && h.iter().zip(tr.iter()).all(|(x, y)| x.epoch == y.0 && x.vh == vhash(&y.1));
        ok_hist += same as usize; ok_latest += (h.last().map(|x| x.vh) == tr.last().map(|y| vhash(&y.1))) as usize;
        // as-of-t answers from the latest digest, for three past epochs, against what that epoch's own truth was
        let mut okp = true; let mut okc = true;
        for t in [epochs as u64 / 4, epochs as u64 / 2, 3 * epochs as u64 / 4] {
            let then: Vec<[u64; 4]> = tr.iter().filter(|y| y.0 <= t).map(|y| vhash(&y.1)).collect();
            let now: Vec<[u64; 4]> = h.iter().filter(|x| x.epoch <= t).map(|x| x.vh).collect(); okp &= then == now;
            // consistency (value unchanged between t and the end) holds iff the truth has no update after t
            let claim = !h.iter().any(|x| x.epoch > t); okc &= claim == !tr.iter().any(|y| y.0 > t);
        }
        ok_past += okp as usize; ok_cons += okc as usize;
    }
    // unauthorized update: the server appends a key for user 5; the owner's next monitoring read must show an entry it did not make
    let victim = 5usize; let known = truth[victim].len();
    let t = d.append(&[(derive(victim, known / C), b"attacker-key".to_vec())], true); let dg2 = d.digest(); let okx = dict::verify_transition(&p, Some(&dg), &dg2, &t);
    let seen = read(&d, &dg2, victim).map(|x| x.0.len()).unwrap_or(0);
    println!("{{\"q\":{},\"entries\":{},\"users\":{},\"max_versions_of_one_user\":{},\"transitions_ok\":\"{}/{}\",\"readers\":{},\"latest_ok\":{},\"full_history_ok\":{},\"past_epoch_answers_ok\":{},\"consistency_claims_ok\":{},\"mean_probes\":{:.2},\"one_probe_fraction\":{:.3},\"mean_bytes_per_read\":{},\"max_bytes_per_read\":{},\"unauthorized_update_accepted_by_audit\":{},\"owner_sees_extra_entry\":{}}}",
        q, d.count(), users, maxv, ok_t, epochs, n, ok_latest, ok_hist, ok_past, ok_cons, probes as f64 / n as f64, one_probe as f64 / n as f64, bytes / n, maxb, okx, seen == known + 1);
}
/// Catch-up by skip proofs: a party holding the digest of epoch s adopts the digest of epoch t by verifying O(log(t-s)) span proofs
/// (dyadic waypoints) and one full chain audit, instead of every epoch in between.  usage: catchup N K Q G [J0]
fn catchup(a: &[String]) {
    use std::collections::{BTreeMap, BTreeSet, HashSet}; use std::time::Instant;
    let g = |i: usize| a[i].parse::<usize>().unwrap();
    let (n, k, q, gl) = (g(0), g(1), g(2), g(3)); let j0 = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(3);
    // optional trace: a CSV with header `epoch,timestamp,new_keys,updated_keys,...`; epoch sizes are new_keys + updated_keys
    let ks: Vec<usize> = match (a.get(5), a.get(6)) {
        (Some(path), Some(cnt)) => { let cnt: usize = cnt.parse().unwrap(); let txt = std::fs::read_to_string(path).expect("trace file");
            txt.lines().skip(1).take(cnt).map(|l| { let c: Vec<&str> = l.split(',').collect(); c[2].trim().parse::<usize>().unwrap() + c[3].trim().parse::<usize>().unwrap() }).collect() }
        _ => vec![k; n / k],
    };
    let traced = a.get(5).is_some();
    let p = Params { rho: 3, a: 3, j0, g: gl, q, b: 4 }; let epochs = ks.len();
    fn waypoints(s: usize, t: usize) -> Vec<usize> { let mut v = vec![s]; let mut cur = s; while cur < t { let mut step = 1; while cur % (2 * step) == 0 && cur + 2 * step <= t { step *= 2; } cur += step; v.push(cur); } v }
    let pairs: Vec<(usize, usize)> = vec![(1, epochs), (1, epochs - 1), (epochs / 2 + 1, epochs - 1), (epochs - 9, epochs - 1), (epochs - 2, epochs - 1)];
    let spans: BTreeSet<(usize, usize)> = pairs.iter().flat_map(|(s, t)| { let w = waypoints(*s, *t); w.windows(2).map(|x| (x[0], x[1])).collect::<Vec<_>>() }).collect();
    let mut last_use: BTreeMap<usize, usize> = BTreeMap::new(); for (u, v) in &spans { let e = last_use.entry(*u).or_insert(*v); *e = (*e).max(*v); }
    let attack_span = { let w = waypoints(pairs[0].0, pairs[0].1); (w[w.len() - 2], w[w.len() - 1]) };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    let mut snaps: BTreeMap<usize, dict::Dict> = BTreeMap::new(); let mut digs: Vec<Option<dict::Digest>> = vec![None; epochs + 1];
    let mut per_epoch: Vec<usize> = vec![0; epochs + 1]; let mut base: Vec<usize> = vec![0; epochs + 1]; let mut bkeys: Vec<u64> = Vec::new(); let mut okt = 0;
    let mut res: BTreeMap<(usize, usize), (usize, usize, usize, usize, f64, f64, bool)> = BTreeMap::new();
    let mut audits: BTreeMap<usize, (usize, usize, f64, bool)> = BTreeMap::new(); let mut attack = String::new(); let mut peak_snaps = 0usize;
    let mut series: Vec<String> = Vec::new(); let (mut t_append, mut t_verify) = (0f64, 0f64); let mut total = 0usize;
    for ep in 1..=epochs {
        let k = ks[ep - 1]; total += k;
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..k).map(|i| (format!("c-{}-{}", ep, i).into_bytes(), b"v".to_vec())).collect();
        let mut nk: Vec<u64> = items.iter().map(|(l, _)| baseline::key(l)).collect(); nk.sort_unstable();
        base[ep] = baseline::audit_bytes(baseline::append_siblings(&bkeys, &nk, 63), k); bkeys.extend(nk); bkeys.sort_unstable();
        let ta = Instant::now(); let t = d.append(&items, true); let dta = ta.elapsed().as_secs_f64(); let dg = d.digest();
        let tv = Instant::now(); okt += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; let dtv = tv.elapsed().as_secs_f64(); per_epoch[ep] = t.bytes();
        t_append += dta; t_verify += dtv;
        if traced { series.push(format!("[{},{},{},{},{:.3},{:.2},{}]", k, t.bytes(), t.merge.multi_bytes + t.audit.multi_bytes, base[ep], dta, dtv * 1e3, t.target)); }
        for (u, v) in spans.iter().filter(|(_, v)| *v == ep) {
            let old = &snaps[u]; let go = digs[*u].as_ref().unwrap();
            let t0 = Instant::now(); let sp = d.span_prove(old, (go, &dg), false); let tp = t0.elapsed().as_secs_f64();
            let t1 = Instant::now(); let ok = dict::verify_span(&p, go, &dg, &sp); let tv = t1.elapsed().as_secs_f64();
            res.insert((*u, *v), (sp.bytes(), sp.multi_bytes(), sp.tables(), sp.t, tp, tv, ok));
            if (*u, *v) == attack_span {
                // the later state lacks an entry that the earlier state shows
                let tspan = sp.t;
                let old_seq: HashSet<u64> = (0..=tspan).filter_map(|i| old.levels[i].as_ref()).flat_map(|t| t.slots.iter().flatten().map(|e| e.seq)).collect();
                let mut bad = d.clone(); bad.strict = false; let mut removed = false;
                for i in (0..=tspan).rev() { if removed { break; } if let Some(tb) = bad.levels[i].as_ref() {
                    let mut slots = tb.slots.clone();
                    'f: for sl in slots.iter_mut() { for c in 0..sl.len() { if old_seq.contains(&sl[c].seq) { sl.remove(c); removed = true; break 'f; } } }
                    if removed { bad.levels[i] = Some(std::sync::Arc::new(table::Table::build(&p, table::Kind::Level(i), p.j(i), slots))); } } }
                bad.rebuild_chain(None); let gb = bad.digest();
                let a1 = dict::verify_span(&p, go, &gb, &bad.span_prove(old, (go, &gb), false));          // victim simply missing
                let a2 = dict::verify_span(&p, go, &gb, &bad.span_prove(old, (go, &gb), true));           // another new cell marked as its match
                drop(bad);
                // a cell added during the span is stamped as if it had existed before the span started
                let mut bd = d.clone(); bd.strict = false; let mut done = false;
                for i in 0..=tspan { if done { break; } if let Some(tb) = bd.levels[i].as_ref() {
                    let mut slots = tb.slots.clone();
                    'g: for sl in slots.iter_mut() { for c in 0..sl.len() { if !old_seq.contains(&sl[c].seq) { sl[c].epoch = old.epoch; done = true; break 'g; } } }
                    if done { bd.levels[i] = Some(std::sync::Arc::new(table::Table::build(&p, table::Kind::Level(i), p.j(i), slots))); } } }
                bd.rebuild_chain(None); let gbd = bd.digest();
                let a6 = done && dict::verify_span(&p, go, &gbd, &bd.span_prove(old, (go, &gbd), false));
                drop(bd);
                let mut g3 = dg.clone(); let hi = (tspan + 1..p.g).find(|i| g3.roots[*i].is_some());
                let a3 = match hi { Some(i) => { g3.roots[i].as_mut().unwrap()[0] ^= 1; format!("{}", dict::verify_span(&p, go, &g3, &sp)) } None => "not applicable".to_string() };
                let a4 = dict::verify_span(&p, &dg, go, &sp);                                  // direction swapped
                let mut h5 = sp; let (mut m5, mut a5) = (0usize, 0usize);
                let nt = h5.proof.as_ref().unwrap().tabs.len();
                for n in 0..nt {
                    let ne = h5.proof.as_ref().unwrap().tabs[n].ev_m.len();
                    for kx in 0..ne { h5.proof.as_mut().unwrap().tabs[n].ev_m[kx].0[0] ^= 1; m5 += 1; a5 += dict::verify_span(&p, go, &dg, &h5) as usize; h5.proof.as_mut().unwrap().tabs[n].ev_m[kx].0[0] ^= 1; }
                    h5.proof.as_mut().unwrap().tabs[n].w0.0[0] ^= 1; m5 += 1; a5 += dict::verify_span(&p, go, &dg, &h5) as usize; h5.proof.as_mut().unwrap().tabs[n].w0.0[0] ^= 1;
                    if h5.proof.as_ref().unwrap().tabs[n].mult_root.is_some() {
                        h5.proof.as_mut().unwrap().tabs[n].mult_root.as_mut().unwrap()[0] ^= 1; m5 += 1; a5 += dict::verify_span(&p, go, &dg, &h5) as usize; h5.proof.as_mut().unwrap().tabs[n].mult_root.as_mut().unwrap()[0] ^= 1;
                    }
                }
                for qn in 0..2.min(p.q) { let nl = h5.proof.as_ref().unwrap().queries[qn].rows.len();
                    for l in 0..nl { let nr = h5.proof.as_ref().unwrap().queries[qn].rows[l].len(); for r in 0..nr { let nm = h5.proof.as_ref().unwrap().queries[qn].rows[l][r].mult.len();
                        for kx in 0..nm { h5.proof.as_mut().unwrap().queries[qn].rows[l][r].mult[kx] ^= 1; m5 += 1; a5 += dict::verify_span(&p, go, &dg, &h5) as usize; h5.proof.as_mut().unwrap().queries[qn].rows[l][r].mult[kx] ^= 1; } } } }
                let still = dict::verify_span(&p, go, &dg, &h5);
                attack = format!("\"attack_entry_removed_accepted\":{},\"attack_removed_and_forged_match_accepted\":{},\"attack_upper_level_changed_accepted\":\"{}\",\"attack_direction_swapped_accepted\":{},\"attack_backdated_new_entry_accepted\":{},\"proof_mutations\":{},\"proof_mutations_accepted\":{},\"unmodified_proof_still_accepted\":{},", a1, a2, a3, a4, a6, m5, a5, still);
            }
        }
        if pairs.iter().any(|(_, t)| *t == ep) {
            let top = d.top().unwrap(); let au = d.audit(top, true); let t1 = Instant::now(); let ok = dict::verify_full_audit(&p, &dg, &au);
            audits.insert(ep, (au.bytes(), au.multi_bytes, t1.elapsed().as_secs_f64(), ok));
        }
        if last_use.contains_key(&ep) { snaps.insert(ep, d.snapshot()); }
        snaps.retain(|u, _| last_use[u] > ep); peak_snaps = peak_snaps.max(snaps.len());
        digs[ep] = Some(dg.clone()); prev = Some(dg);
    }
    // lookups against the final digest
    let dgf = prev.clone().unwrap(); let (mut lb, mut lmax, mut lok, mut lus, mut vus) = (0usize, 0usize, 0usize, 0f64, 0f64); let nq = 300;
    for qi in 0..nq {
        let ep = 1 + (qi * 7919) % epochs; let l = if qi % 5 == 4 { format!("absent-{}", qi) } else { format!("c-{}-{}", ep, (qi * 104729) % ks[ep - 1]) };
        let t0 = Instant::now(); let pf = d.lookup(l.as_bytes()); lus += t0.elapsed().as_secs_f64();
        let t1 = Instant::now(); let r = dict::verify_lookup(&p, &dgf, l.as_bytes(), &pf); vus += t1.elapsed().as_secs_f64();
        lok += r.map(|h| h.len() == if qi % 5 == 4 { 0 } else { 1 }).unwrap_or(false) as usize; lb += pf.bytes(); lmax = lmax.max(pf.bytes());
    }
    let store: usize = d.levels.iter().flatten().map(|t| 8 * t.lde.len() * (1usize << t.logn) + 64 * (1usize << (t.logn + p.rho))).sum::<usize>()
        + d.chain.as_ref().unwrap().layers.iter().flatten().map(|l| 8 * gf::DEG * l.evals.len() + 64 * l.evals.len() / (1 << p.a)).sum::<usize>();
    let mut rows = Vec::new(); let mut all_ok = true;
    for (s, t) in &pairs {
        let wp = waypoints(*s, *t); let (mut bytes, mut multi, mut tprove, mut tver, mut tables, mut tmax) = (0usize, 0usize, 0f64, 0f64, 0usize, 0usize);
        for w in wp.windows(2) { let e = &res[&(w[0], w[1])]; let db = digs[w[1]].as_ref().unwrap().bytes();
            bytes += e.0 + db; multi += e.1 + db; tables += e.2; tmax = tmax.max(e.3); tprove += e.4; tver += e.5; all_ok &= e.6; }
        let au = &audits[t]; bytes += au.0; multi += au.1; tver += au.2; all_ok &= au.3;
        let lin: usize = per_epoch[*s + 1..=*t].iter().sum(); let bl: usize = base[*s + 1..=*t].iter().sum();
        rows.push(format!("{{\"from\":{},\"to\":{},\"epochs_skipped\":{},\"updates_skipped\":{},\"spans\":{},\"tables_in_proofs\":{},\"max_level\":{},\"catchup_bytes\":{},\"catchup_multiproof_bytes\":{},\"per_epoch_audit_bytes\":{},\"merkle_append_only_bytes\":{},\"span_prove_s\":{:.2},\"catchup_verify_ms\":{:.1}}}",
            s, t, t - s, ks[*s..*t].iter().sum::<usize>(), wp.len() - 1, tables, tmax, bytes, multi, lin, bl, tprove, tver * 1e3));
    }
    println!("{{\"n\":{},\"k\":{},\"q\":{},\"levels\":{},\"epochs\":{},\"threads\":{},\"transitions_ok\":\"{}/{}\",\"all_spans_and_audits_verify\":{},{}\"peak_live_snapshots\":{},\"entries\":{},\"append_s_total\":{:.1},\"append_us_per_entry\":{:.1},\"audit_verify_ms_mean\":{:.2},\"lookups_ok\":\"{}/{}\",\"lookup_mean_bytes\":{},\"lookup_max_bytes\":{},\"lookup_server_us\":{:.1},\"lookup_verify_us\":{:.1},\"persistent_bytes_per_entry\":{},\"catchups\":[{}],\"series_fields\":\"k,audit_bytes,audit_multiproof_bytes,merkle_append_only_bytes,append_s,verify_ms,target\",\"series\":[{}]}}",
        if traced { total } else { n }, if traced { 0 } else { k }, q, gl, epochs, par::threads(), okt, epochs, all_ok, attack, peak_snaps, total, t_append, t_append * 1e6 / total as f64, t_verify * 1e3 / epochs as f64,
        lok, nq, lb / nq, lmax, lus * 1e6 / nq as f64, vus * 1e6 / nq as f64, store / total, rows.join(","), series.join(","));
}
/// Encoding attack: the server stores the occupancy flag of a visible entry as 1 + p instead of 1.  As a field element nothing changed,
/// so every proof is honest and every audit passes; a verifier that compares raw 64-bit words would no longer see the entry.
fn noncanonical() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mk = |ep: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..30).map(|k| (format!("nc{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
    for ep in 0..3 { let t = d.append(&mk(ep), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let prev = prev.unwrap(); let target = { let mut d2 = d.clone(); d2.append(&mk(3), false).target };
    let victim = (0..3).flat_map(|ep| mk(ep)).map(|x| x.0).find(|l| dict::verify_lookup(&p, &prev, l, &d.lookup(l)).map(|h| h.len() == 1 && h[0].level <= target).unwrap_or(false)).expect("victim");
    let before = dict::verify_lookup(&p, &prev, &victim, &d.lookup(&victim)).map(|h| h.len());
    d.attack = Some(victim.clone()); d.attack_kind = 5;                       // strict stays on: the committed word is an exact codeword
    let t = d.append(&mk(3), false); let dg = d.digest();
    let audit = dict::verify_transition(&p, Some(&prev), &dg, &t);
    let after = dict::verify_lookup(&p, &dg, &victim, &d.lookup(&victim)).map(|h| h.len());
    println!("non-canonical occupancy flag: transition accepted={} | victim hits before={:?} | lookup after={} (a rejected proof is the safe outcome; Some(0) would mean the entry vanished silently)",
        audit, before, match after { None => "rejected".to_string(), Some(n) => format!("accepted with Some({}) hits", n) });
}
/// Degree-shift attack on the multiset argument (see merge::SUMSHIFT): the output table lacks an entry / has an altered value,
/// and the prover hides the imbalance in the degree-n coefficient of a helper column.
fn sumshift() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let es: Vec<Entry> = (0..20u64).map(|k| Entry::new(format!("user{}", k).as_bytes(), b"key", 5, k)).collect();
    let batch = batch_table(&p, 5, &es);
    let run = |name: &str, out_es: Vec<Entry>| {
        let (slots, left) = place(&p, 2, &out_es); assert!(left.is_empty());
        let lvl = Table::build(&p, Kind::Level(2), p.j(2), slots); let tabs = [(&batch, false), (&lvl, true)];
        merge::SUMSHIFT.store(false, std::sync::atomic::Ordering::Relaxed);
        let (pf0, _) = merge::prove(&p, &tabs, 0, true, 0, None, None, None); let plain = merge::verify(&p, &pubs(&tabs), 0, &pf0, None, None);
        merge::SUMSHIFT.store(true, std::sync::atomic::Ordering::Relaxed);
        let (pf1, cons) = merge::prove(&p, &tabs, 0, true, 0, None, None, None); let shifted = merge::verify(&p, &pubs(&tabs), 0, &pf1, None, None);
        merge::SUMSHIFT.store(false, std::sync::atomic::Ordering::Relaxed);
        println!("degree-shift attack, {:<16}: accepted without the shift={} | with the shift={} (prover's own low-degree check passed={})", name, plain, shifted, cons);
    };
    run("honest output", es.clone());
    run("one entry dropped", es[1..].to_vec());
    let mut e2 = es.clone(); e2[3].vh[0] ^= 1; run("one value altered", e2);
    let mut e3 = es.clone(); e3.push(Entry::new(b"ghost-user", b"attacker-key", 5, 99)); run("one entry added", e3);
}
/// Tag ledger: end-to-end run with an auditor, lookups checked against the truth, and attacks.
fn ledger_test() {
    use ledger::*; use std::collections::{HashMap, HashSet};
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 20, b: 4 }; let (tb, m, logb) = (44usize, 500usize, 6usize);
    let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb);
    let mut truth: HashMap<Vec<u8>, Vec<(u64, Vec<u8>)>> = HashMap::new(); let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut rng = 0xA5A5_1234_9E37_79B9u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng as usize };
    let (mut ok_ep, mut nl, mut ok_latest, mut ok_hist, mut flushes, mut fresh) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut snap: Option<(Ledger, Auditor, Vec<(Vec<u8>, Vec<u8>)>)> = None; let epochs = 48u64;
    let batch = |ep: u64, labels: &mut Vec<Vec<u8>>, truth: &HashMap<Vec<u8>, Vec<(u64, Vec<u8>)>>, next: &mut dyn FnMut() -> usize, fresh: &mut usize| -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut items = Vec::new(); let mut seen: HashSet<Vec<u8>> = HashSet::new();
        for k in 0..60 {
            let mut l: Option<Vec<u8>> = None;
            if k % 5 == 0 && labels.len() > 20 { let c = labels[next() % labels.len()].clone(); if truth.get(&c).map(|v| v.len()).unwrap_or(0) < 3 && !seen.contains(&c) { l = Some(c); } }
            let l = l.unwrap_or_else(|| { *fresh += 1; let n = format!("led-{}", *fresh).into_bytes(); labels.push(n.clone()); n });
            seen.insert(l.clone()); items.push((l, format!("key-{}-{}", ep, k).into_bytes()));
        }
        items
    };
    for ep in 1..=epochs {
        let items = batch(ep, &mut labels, &truth, &mut next, &mut fresh);
        if srv.list.len() + items.len() >= m && snap.is_none() && ep > 12 { snap = Some((srv.clone(), aud.clone(), items.clone())); }
        let msg = srv.append(&items); flushes += msg.flush.is_some() as usize;
        ok_ep += aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false) as usize;
        for (l, v) in &items { truth.entry(l.clone()).or_default().push((ep, v.clone())); }
        let dg = srv.digest();
        for q in 0..25 {
            let l = if q < 22 { labels[next() % labels.len()].clone() } else { format!("absent-{}-{}", ep, q).into_bytes() };
            let hist: Vec<(u64, [u8; 32])> = truth.get(&l).map(|v| v.iter().rev().map(|(e, x)| (*e, value_hash(x))).collect()).unwrap_or_default();
            let r1 = verify_lookup(&p, tb, logb, &dg, &l, &srv.lookup(&l, false), false).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>());
            let r2 = verify_lookup(&p, tb, logb, &dg, &l, &srv.lookup(&l, true), true).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>());
            nl += 1; ok_latest += (r1 == Some(hist.iter().take(1).cloned().collect())) as usize; ok_hist += (r2 == Some(hist)) as usize;
        }
    }
    println!("ledger: epochs accepted by the auditor with identical digests={}/{} flushes={} entries={} | latest ok={}/{} full history ok={}/{}", ok_ep, epochs, flushes, srv.mmr.size(), ok_latest, nl, ok_hist, nl);
    if std::env::var("FOLDLOG_CHECK_MULTI").is_ok() { println!("ledger: multiproof encoding of every Merkle tree in {} proofs decoded back to the verifier's paths, sizes equal to the reported ones", merge::MULTI_CHECKS.load(std::sync::atomic::Ordering::Relaxed)); }
    // --- attacks on the flush
    let (s0, a0, items0) = snap.expect("no flush epoch seen");
    let honest = { let (mut s, mut a) = (s0.clone(), a0.clone()); a.step(&s.append(&items0)).is_some() };
    let omit = { let (mut s, mut a) = (s0.clone(), a0.clone()); s.flush_omit = Some(s.list[3].1); a.step(&s.append(&items0)).is_some() };
    let swap = { let (mut s, mut a) = (s0.clone(), a0.clone()); s.flush_swap = Some(s.list[5].1); a.step(&s.append(&items0)).is_some() };
    let shift = { let (mut s, mut a) = (s0.clone(), a0.clone()); s.flush_omit = Some(s.list[3].1); merge::SUMSHIFT.store(true, std::sync::atomic::Ordering::Relaxed);
        let r = a.step(&s.append(&items0)).is_some(); merge::SUMSHIFT.store(false, std::sync::atomic::Ordering::Relaxed); r };
    println!("ledger flush: honest accepted={} | one pending tag left out of the index accepted={} | one tag given another fingerprint accepted={} | tag left out and hidden by a degree shift accepted={}", honest, omit, swap, shift);
    // --- a leaf published with a wrong tag, and a malformed leaf: invisible to everyone, before and after the flush
    for kind in 0..3 {
        let (mut s, mut a) = (srv.clone(), aud.clone()); let x = format!("victim-{}", kind).into_bytes(); let y = format!("bystander-{}", kind).into_bytes();
        // kind 2: the published tag differs from the label's tag only in address bit 31, above the slot bits of the largest level
        if kind == 0 { s.mistag = Some(x.clone()); } else if kind == 2 { s.mistag = Some(x.clone()); s.mistag_bit = 31; } else { s.badpos = Some(x.clone()); }
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..40).map(|k| (format!("fill-{}-{}", kind, k).into_bytes(), b"v".to_vec())).collect(); items.push((x.clone(), b"hidden".to_vec())); items.push((y.clone(), b"shown".to_vec()));
        let acc = a.step(&s.append(&items)).map(|d| d.same(&s.digest())).unwrap_or(false); s.mistag = None; s.badpos = None;
        let see = |s: &Ledger, l: &[u8]| verify_lookup(&p, tb, logb, &s.digest(), l, &s.lookup(l, true), true).map(|h| h.len());
        let before = (see(&s, &x), see(&s, &y)); let mut n = 0;
        while !s.list.is_empty() || n == 0 { n += 1; let it: Vec<(Vec<u8>, Vec<u8>)> = (0..60).map(|k| (format!("more-{}-{}-{}", kind, n, k).into_bytes(), b"v".to_vec())).collect(); assert!(a.step(&s.append(&it)).is_some()); }
        println!("ledger {}: auditor accepted={} | hits for the leaf's label / a bystander while pending={:?} after the flush={:?}", ["wrong tag published", "malformed leaf", "tag wrong only in a high address bit"][kind], acc, before, (see(&s, &x), see(&s, &y)));
    }
    // --- labels ground to share one index address: what does not fit stays pending and remains readable; the flush does not escalate
    {
        let (mut s, mut a) = (srv.clone(), aud.clone()); let jt = p.j(p.g - 1); let mask = (1u64 << jt) - 1;
        let target = b"collide-target".to_vec(); let tt = tag_of(&label_hash(&target), tb) & mask;
        let mut junk: Vec<Vec<u8>> = Vec::new(); let mut k = 0u64;
        while junk.len() < 40 { k += 1; let l = format!("junk-{}", k).into_bytes(); if tag_of(&label_hash(&l), tb) & mask == tt { junk.push(l); } }
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = junk.iter().map(|l| (l.clone(), b"j".to_vec())).collect(); items.push((target.clone(), b"t".to_vec()));
        let see = |s: &Ledger, l: &[u8]| verify_lookup(&p, tb, logb, &s.digest(), l, &s.lookup(l, true), true).map(|h| h.len());
        let (mut ok, mut flushes, mut kept, mut targets, mut n, mut readable) = (true, 0usize, Vec::new(), Vec::new(), 0usize, true);
        let mut msg = s.append(&items); let mut snap: Option<(Ledger, Auditor, Vec<(Vec<u8>, Vec<u8>)>)> = None;
        loop {
            ok &= a.step(&msg).map(|d| d.same(&s.digest())).unwrap_or(false);
            if let Some((t, _)) = &msg.flush { flushes += 1; kept.push(msg.kept.len()); targets.push(t.target);
                readable &= junk.iter().chain(std::iter::once(&target)).all(|l| see(&s, l) == Some(1)); if flushes == 3 { break; } }
            n += 1; let it: Vec<(Vec<u8>, Vec<u8>)> = (0..60).map(|k| (format!("cfill-{}-{}", n, k).into_bytes(), b"v".to_vec())).collect();
            if flushes == 0 && s.list.len() + it.len() >= m { snap = Some((s.clone(), a.clone(), it.clone())); }
            msg = s.append(&it);
        }
        // tampering with the list of tags left pending, at the first flush of this run
        let (s0, a0, it0) = snap.expect("flush epoch");
        let mk = |f: &dyn Fn(&mut EpochMsg, &Ledger)| { let (mut s, mut a) = (s0.clone(), a0.clone()); let mut msg = s.append(&it0); assert!(msg.flush.is_some() && !msg.kept.is_empty()); f(&mut msg, &s0); a.step(&msg).is_some() };
        let r0 = mk(&|_, _| {});
        let r1 = mk(&|m, _| { m.kept.remove(0); });                                               // a tag neither in the index nor pending any more
        let r2 = mk(&|m, s| { let extra = s.list.iter().map(|x| x.1).find(|pos| !m.kept.contains(pos)).unwrap(); m.kept.push(extra); m.kept.sort_unstable(); });   // in the index and still pending
        let r3 = mk(&|m, _| { m.kept.insert(0, 0); });                                            // a position that is not pending
        let r4 = mk(&|m, _| { let x = m.kept[0]; m.kept.insert(0, x); });                         // a duplicate
        let r5 = { let (mut s, mut a) = (srv.clone(), aud.clone()); let mut msg = s.append(&[(b"nk".to_vec(), b"v".to_vec())]); assert!(msg.flush.is_none()); msg.kept.push(s.list[0].1); a.step(&msg).is_some() };
        println!("ledger colliding addresses: 40 labels ground onto the address of another one | auditor accepted with identical digests={} | flushes={} rewrote levels up to {:?} of {} and left {:?} tags pending | all 41 labels readable after every flush={} | list of pending tags tampered: untouched={} one removed={} one added={} not pending={} duplicate={} outside a flush={}",
            ok, flushes, targets, p.g - 1, kept, readable, r0, r1, r2, r3, r4, r5);
    }
    // --- flush proofs made in the background: a proof is published `lag` epochs after the pending set was cut; tags that arrive in
    //     between stay pending and are served from the pending table
    {
        let (m2, lag) = (300usize, 3u64); let mut s = Ledger::new(p, tb, m2, logb); s.lag = lag; let mut a = Auditor::new(p, tb, logb);
        let (mut ok, mut flushes, mut inflight, mut maxpend, mut nl2, mut okl, mut late) = (true, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
        let mut labs: Vec<Vec<u8>> = Vec::new(); let mut snap: Option<(Ledger, Auditor, Vec<(Vec<u8>, Vec<u8>)>)> = None;
        for ep in 1..=40u64 {
            let items: Vec<(Vec<u8>, Vec<u8>)> = (0..60).map(|k| (format!("bg-{}-{}", ep, k).into_bytes(), format!("v{}", ep).into_bytes())).collect();
            if snap.is_none() && s.job.map(|(due, _)| due == ep).unwrap_or(false) { snap = Some((s.clone(), a.clone(), items.clone())); }
            let msg = s.append(&items); for (l, _) in &items { labs.push(l.clone()); }
            if msg.flush.is_some() { flushes += 1; late += s.mmr.size() - msg.cut as usize; }
            inflight += s.job.is_some() as usize; maxpend = maxpend.max(s.list.len());
            ok &= a.step(&msg).map(|d| d.same(&s.digest())).unwrap_or(false);
            let dg = s.digest();
            for _ in 0..12 { let l = &labs[next() % labs.len()]; nl2 += 1; okl += (verify_lookup(&p, tb, logb, &dg, l, &s.lookup(l, false), false).map(|h| h.len()) == Some(1)) as usize; }
        }
        let (s0, a0, it0) = snap.expect("a flush epoch with a lag");
        let mk = |f: &dyn Fn(&mut EpochMsg, u64)| { let (mut s, mut a) = (s0.clone(), a0.clone()); let mut msg = s.append(&it0); assert!(msg.flush.is_some() && msg.cut < s.mmr.size() as u64); f(&mut msg, s.mmr.size() as u64); a.step(&msg).is_some() };
        let c0 = mk(&|_, _| {}); let c1 = mk(&|m, _| { m.cut -= 1; }); let c2 = mk(&|m, _| { m.cut += 1; }); let c3 = mk(&|m, _| { m.cut = 0; }); let c4 = mk(&|m, size| { m.cut = size + 1; }); let c5 = mk(&|m, _| { m.kept.push(m.cut); });
        let c6 = { let (mut s, mut a) = (srv.clone(), aud.clone()); let mut msg = s.append(&[(b"nc".to_vec(), b"v".to_vec())]); assert!(msg.flush.is_none()); msg.cut = 1; a.step(&msg).is_some() };
        println!("ledger background flush (proof published {} epochs after the cut): auditor accepted with identical digests={} | flushes={} epochs with a proof in the making={} tags that arrived meanwhile and stayed pending={} largest pending table={} (flush threshold {}) | lookups ok={}/{} | cut tampered: untouched={} cut-1={} cut+1={} cut=0={} cut beyond the log={} kept at the cut={} cut outside a flush={}",
            lag, ok, flushes, inflight, late, maxpend, m2, okl, nl2, c0, c1, c2, c3, c4, c5, c6);
    }
    // --- the pending table has a cap (64 tags per bucket on average): an auditor refuses to hold more, so a server has to flush
    {
        let lb = 4usize; let cap = max_pending(lb); let mut s = Ledger::new(p, tb, usize::MAX, lb); let mut a = Auditor::new(p, tb, lb);
        let mk = |tag: &str, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("cap-{}-{}", tag, k).into_bytes(), b"v".to_vec())).collect() };
        let r1 = a.step(&s.append(&mk("a", cap - 20))).is_some(); let r2 = a.step(&s.append(&mk("b", 30))).is_some(); let r3 = a.step(&Ledger::new(p, tb, usize::MAX, lb).append(&mk("c", cap + 1))).is_some();
        // a full bucket costs one hash per added tag: every tag of this run falls into one bucket
        let mut s2 = Ledger::new(p, tb, usize::MAX, lb); let mut a2 = Auditor::new(p, tb, lb); let lh = label_hash(b"same-bucket"); let h0 = a2.hashes; let mut okb = true;
        for e in 0..50 { s2.raw = (0..20).map(|k| Row { tag: (((e * 20 + k) as u64) << lb) & ((1u64 << tb) - 1), lh, vh: value_hash(b"x"), role: 0, epoch: None, lpos: None }).collect(); okb &= a2.step(&s2.append(&[])).map(|d| d.same(&s2.digest())).unwrap_or(false); }
        println!("ledger pending cap ({} tags for {} buckets): {} pending tags accepted={} | 30 more accepted={} | {} tags in one epoch accepted={} | 1000 tags sent into a single bucket over 50 epochs: accepted={} auditor hash computations={} (linear in the number of tags)", cap, 1 << lb, cap - 20, r1, r2, cap + 1, r3, okb, a2.hashes - h0);
    }
    // --- tampering with lookup proofs
    let dg = srv.digest(); let multi = labels.iter().find(|l| truth[*l].len() == 2).unwrap().clone();
    let check = |pf: &LProof, all: bool| verify_lookup(&p, tb, logb, &dg, &multi, pf, all).is_some();
    let base = check(&srv.lookup(&multi, false), false);
    let mut t1 = srv.lookup(&multi, false); t1.probes[0].entries.remove(0);
    let mut t2 = srv.lookup(&multi, false); let mut all = srv.lookup(&multi, true); t2.probes[0].entries = vec![all.probes[0].entries.remove(1)];
    let mut t3 = srv.lookup(&multi, false); t3.probes[0].entries[0].vh[0] ^= 1;
    let mut t4 = srv.lookup(&multi, false); t4.probes[0].bucket.push((7, 7, 7));
    let mut t5 = srv.lookup(&multi, false); if let Some(ix) = t5.probes[0].index.as_mut() { if let Some(r) = ix.rows.iter_mut().flatten().next() { r.0[0] ^= 1; } }
    let mut t6 = srv.lookup(&multi, true); t6.probes[0].entries.pop();
    println!("ledger lookup tampering: untouched accepted={} | newest opening removed={} | older version presented as newest={} | value changed={} | pending bucket changed={} | index row changed={} | history with one opening missing={}",
        base, check(&t1, false), check(&t2, false), check(&t3, false), check(&t4, false), check(&t5, false), check(&t6, true));
    // --- tampering with the epoch message
    let items = batch(epochs + 1, &mut labels, &truth, &mut next, &mut fresh);
    let mk = |f: &dyn Fn(&mut EpochMsg)| { let (mut s, mut a) = (srv.clone(), aud.clone()); let mut msg = s.append(&items); f(&mut msg); a.step(&msg).map(|d| d.same(&s.digest())) };
    let r0 = mk(&|_| {});
    let r1 = mk(&|m| { m.roots.pop(); });
    let r2 = mk(&|m| { let mut t = ef_decode(&m.tags, tb).unwrap(); t[0] ^= 1; t.sort_unstable(); m.tags = ef_encode(&t, tb); });
    let r3 = mk(&|m| { m.tags.push(0); });
    let r4 = mk(&|m| { let n = m.tags.len(); m.tags.truncate(n - 3); });
    let r5 = mk(&|m| { m.roots[0][0] ^= 1; });
    println!("ledger message tampering (Some(true) = accepted with the server's digest, Some(false) = accepted but digests differ, None = rejected): untouched={:?} | block root removed={:?} | one tag changed={:?} | trailing byte={:?} | truncated={:?} | block root changed={:?}", r0, r1, r2, r3, r4, r5);
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
}
/// Tag ledger on a per-epoch trace (CSV: epoch,timestamp,new_keys,updated_keys,...).  usage: ledgerbench TRACE EPOCHS M TB Q G J0 [A [LAG]]
/// LAG = epochs between cutting the pending set and publishing the flush proof (0 = same epoch).
fn ledger_bench(a: &[String]) {
    use ledger::*; use std::time::Instant;
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let g = |i: usize| a[i].parse::<usize>().unwrap();
    let (epochs, m, tb, q, gl, j0) = (g(1), g(2), g(3), g(4), g(5), g(6)); let ar = a.get(7).map(|s| s.parse().unwrap()).unwrap_or(3); let lag: u64 = a.get(8).map(|s| s.parse().unwrap()).unwrap_or(0);
    let txt = std::fs::read_to_string(&a[0]).expect("trace file");
    let ks: Vec<usize> = txt.lines().skip(1).take(epochs).map(|l| { let c: Vec<&str> = l.split(',').collect(); c[2].trim().parse::<usize>().unwrap() + c[3].trim().parse::<usize>().unwrap() }).collect();
    let p = Params { rho: 3, a: ar, j0, g: gl, q, b: 4 }; let logb = (m.next_power_of_two().trailing_zeros() as usize).saturating_sub(3).max(4);
    let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb);
    let mut series = Vec::new(); let mut flushes = Vec::new(); let (mut ok, mut total, mut state_max, mut t_srv, mut t_flush) = (0usize, 0usize, 0usize, 0f64, 0f64);
    for (ei, &k) in ks.iter().enumerate() {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..k).map(|i| (format!("w-{}-{}", ei + 1, i).into_bytes(), b"v".to_vec())).collect(); total += k;
        let t0 = Instant::now(); let msg = srv.append(&items); let ds = t0.elapsed().as_secs_f64();
        let h0 = aud.hashes; let t1 = Instant::now(); let dg = aud.step(&msg); let da = t1.elapsed().as_secs_f64();
        ok += dg.map(|d| d.same(&srv.digest())).unwrap_or(false) as usize; state_max = state_max.max(aud.state_bytes());
        if let Some((t, d)) = &msg.flush {
            t_flush += ds;
            flushes.push(format!("{{\"epoch\":{},\"target\":{},\"merge_bytes\":{},\"chain_audit_bytes\":{},\"digest_bytes\":{},\"multiproof_bytes\":{},\"prove_s\":{:.2},\"auditor_verify_ms\":{:.1},\"index_entries\":{}}}",
                ei + 1, t.target, t.merge.bytes(), t.audit.bytes(), d.bytes(), t.merge.multi_bytes + t.audit.multi_bytes, ds, da * 1e3, srv.index.count()));
        } else { t_srv += ds; }
        series.push(format!("[{},{},{},{:.3},{}]", k, msg.stream_bytes(), msg.flush_bytes(), da * 1e3, aud.hashes - h0));
    }
    let dg = srv.digest(); let nq = 300; let (mut okl, mut bi, mut bb, mut bo, mut mx, mut ts, mut tv, mut pend_hits) = (0usize, 0usize, 0usize, 0usize, 0usize, 0f64, 0f64, 0usize);
    for qi in 0..nq {
        let ep = 1 + (qi * 7919) % ks.len(); let absent = qi % 5 == 4;
        let l = if absent { format!("absent-{}", qi).into_bytes() } else { format!("w-{}-{}", ep, (qi * 104729) % ks[ep - 1]).into_bytes() };
        let t0 = Instant::now(); let pf = srv.lookup(&l, false); ts += t0.elapsed().as_secs_f64();
        let t1 = Instant::now(); let r = verify_lookup(&p, tb, logb, &dg, &l, &pf, false); tv += t1.elapsed().as_secs_f64();
        okl += r.as_ref().map(|h| if absent { h.is_empty() } else { h.len() == 1 && h[0].1 == ep as u64 }).unwrap_or(false) as usize;
        let (x, y, z) = pf.parts(); bi += x; bb += y; bo += z; mx = mx.max(x + y + z); pend_hits += (!absent && pf.probes[0].bucket.iter().any(|t| t.2 == ep as u64)) as usize;
    }
    let store: usize = srv.index.levels.iter().flatten().map(|t| 8 * t.lde.len() * (1usize << t.logn) + 64 * (1usize << (t.logn + p.rho))).sum::<usize>()
        + srv.index.chain.as_ref().map(|c| c.layers.iter().flatten().map(|l| 8 * gf::DEG * l.evals.len() + 64 * l.evals.len() / (1 << p.a)).sum::<usize>()).unwrap_or(0) + 64 * total + 72 * total;
    println!("{{\"epochs\":{},\"updates\":{},\"m\":{},\"tb\":{},\"q\":{},\"lag_epochs\":{},\"levels\":{},\"threads\":{},\"epochs_ok\":\"{}/{}\",\"lookups_ok\":\"{}/{}\",\"lookup_mean_bytes\":{},\"lookup_max_bytes\":{},\"lookup_index_bytes\":{},\"lookup_pending_bytes\":{},\"lookup_log_bytes\":{},\"lookups_answered_from_pending\":{},\"lookup_server_us\":{:.1},\"lookup_verify_us\":{:.1},\"digest_bytes\":{},\"auditor_state_max_bytes\":{},\"server_s_per_epoch_no_flush\":{:.4},\"flush_prove_s_total\":{:.1},\"storage_bytes_per_entry\":{},\"flushes\":[{}],\"series_fields\":\"k,stream_bytes,flush_bytes,auditor_ms,auditor_hashes\",\"series\":[{}]}}",
        ks.len(), total, m, tb, q, lag, gl, par::threads(), ok, ks.len(), okl, nq, (bi + bb + bo) / nq, mx, bi / nq, bb / nq, bo / nq, pend_hits, ts * 1e6 / nq as f64, tv * 1e6 / nq as f64, dg.bytes(), state_max,
        t_srv / (ks.len() - flushes.len()).max(1) as f64, t_flush, store / total, flushes.join(","), series.join(","));
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
}
/// Size of the per-epoch audit stream of the tag ledger for every epoch of a trace (tags really encoded and decoded; no index).
/// usage: ledgerstream TRACE TB
fn ledger_stream(a: &[String]) {
    use ledger::*;
    let tb: usize = a[1].parse().unwrap(); let txt = std::fs::read_to_string(&a[0]).expect("trace file");
    let ks: Vec<usize> = txt.lines().skip(1).map(|l| { let c: Vec<&str> = l.split(',').collect(); c[2].trim().parse::<usize>().unwrap() + c[3].trim().parse::<usize>().unwrap() }).collect();
    let mut size = 0usize; let mut out = Vec::new(); let mut all_ok = true;
    let rows: Vec<(usize, usize, bool)> = par::map(ks.len(), |ei| {
        let mut tags: Vec<u64> = (0..ks[ei]).map(|i| tag_of(&label_hash(format!("w-{}-{}", ei + 1, i).as_bytes()), tb)).collect(); tags.sort_unstable();
        let enc = ef_encode(&tags, tb); (enc.len(), 0, ef_decode(&enc, tb).map(|d| d == tags).unwrap_or(false)) });
    for (ei, (bytes, _, ok)) in rows.iter().enumerate() { let nb = blocks(size, ks[ei]).len(); size += ks[ei]; all_ok &= *ok; out.push(format!("[{},{},{}]", ks[ei], bytes, 32 * nb)); }
    println!("{{\"tb\":{},\"epochs\":{},\"updates\":{},\"all_decoded\":{},\"series_fields\":\"k,tag_bytes,block_root_bytes\",\"series\":[{}]}}", tb, ks.len(), size, all_ok, out.join(","));
}
/// Reference semantics of the tag ledger for one label, computed directly from every leaf and its published tag: no proofs and no
/// code shared with the reader.  Returns the visible entries at the end of epoch `upto`, newest first, and the canonical block.
fn ledger_oracle(tags: &[(u64, u64)], leaves: &[ledger::Leaf], lh: &[u8; 32], tb: usize, upto: u64, nblocks: usize) -> (Vec<ledger::Hit>, usize) {
    use ledger::*;
    // the search for the first block that does not satisfy `sealed`, with the blocks it asked about
    let search = |sealed: &dyn Fn(usize) -> bool| -> (usize, Vec<usize>, Vec<usize>) {
        let (mut yes, mut no) = (Vec::new(), Vec::new());
        let mut ask = |s: usize| { let r = sealed(s); if r { yes.push(s); } else { no.push(s); } r };
        if !ask(0) { return (0, yes, no); }
        let mut k = 1; while ask((1usize << k) - 1) { k += 1; }
        let (mut lo, mut hi) = ((1usize << (k - 1)) - 1, (1usize << k) - 1);
        while hi - lo > 1 { let mid = (lo + hi) / 2; if ask(mid) { lo = mid; } else { hi = mid; } }
        (hi, yes, no)
    };
    let good = |pos: usize, role: u64| { let lf = &leaves[pos]; lf.0 == *lh && lf.2 == tags[pos].1 && lf.3 == pos as u64 && lf.4 == role && lf.2 <= upto };
    // sealing leaf of every block: the first leaf with the sealing role listed under the block's seal tag
    let seal: Vec<Option<usize>> = (0..nblocks).map(|s| { let st = seal_tag(lh, s, tb); (0..leaves.len()).find(|&pos| tags[pos].0 == st && good(pos, 2 * s as u64 + 1)) }).collect();
    let e = |s: usize| if s < nblocks { seal[s].map(|pos| leaves[pos].2) } else { None };
    let (beta, _, _) = search(&|s| e(s).is_some());
    let mut out: Vec<((usize, u8, u64), Hit)> = Vec::new();
    for b in 0..nblocks {
        let (res, plus, minus) = search(&|s| s < b); assert!(res == b);
        if plus.iter().any(|s| e(*s).is_none()) { continue; }
        let start = plus.iter().map(|s| e(*s).unwrap()).max().unwrap_or(0); let end = minus.iter().filter_map(|s| e(*s)).min().unwrap_or(u64::MAX);
        if start > end { continue; }
        let bt = block_tag(lh, b, tb);
        for pos in 0..leaves.len() { if tags[pos].0 == bt && good(pos, 2 * b as u64) && start <= leaves[pos].2 && leaves[pos].2 <= end { out.push(((b, 0, pos as u64), (pos as u64, leaves[pos].2, leaves[pos].1))); } }
        if b > 0 { let pos = seal[b - 1].unwrap(); if leaves[pos].2 == start { out.push(((b - 1, 1, pos as u64), (pos as u64, leaves[pos].2, leaves[pos].1))); } }
    }
    out.sort_by(|a, b| b.0.cmp(&a.0));
    (out.into_iter().map(|x| x.1).collect(), beta)
}
/// Random honest and dishonest servers against the reference semantics.  usage: ledgerfuzz [SEEDS] [EPOCHS]
fn ledger_fuzz(a: &[String]) {
    use ledger::*;
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let seeds: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(24); let epochs: u64 = a.get(1).map(|s| s.parse().unwrap()).unwrap_or(60);
    let p = Params { rho: 3, a: 2, j0: 3, g: 7, q: 20, b: 4 }; let (tb, m, logb) = (40usize, 90usize, 5usize); let nblocks = 1024usize;
    let (mut cmp, mut bad, mut mono, mut mono_bad, mut mut_n, mut mut_acc, mut ep_ok, mut ep_n, mut forged_n, mut max_beta, mut fallback) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut probes_newest = 0usize; let mut first_bad: Option<String> = None; let (mut rng_n, mut rng_bad, mut rng_saved) = (0usize, 0usize, 0usize);
    for seed in 0..seeds {
        let mut rng = 0x9E37_79B9_7F4A_7C15u64 ^ ((seed as u64 + 1) * 0xD1B5_4A32_D192_ED03); let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; (rng >> 11) as usize };
        let mut srv = Ledger::new(p, tb, m, logb); srv.c = 1 + seed % 3; let mut aud = Auditor::new(p, tb, logb);
        let honest_only = seed % 4 == 3; let victim = format!("victim-{}", seed).into_bytes(); let lh = label_hash(&victim);
        let mut tags: Vec<(u64, u64)> = Vec::new(); let mut past: Vec<Vec<Hit>> = vec![Vec::new()]; let mut per_addr: std::collections::HashMap<(usize, bool), usize> = Default::default();
        for ep in 1..=epochs {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..6).map(|k| (format!("pad-{}-{}-{}", seed, ep, k).into_bytes(), b"v".to_vec())).collect();
            let sparse = seed % 4 == 1;                                                              // few honest entries, many forged leaves
            let k = if sparse { [0, 0, 0, 0, 1, 1, 2][next() % 7] } else { [0, 0, 1, 1, 1, 1, 2, 3, 5][next() % 9] }; for i in 0..k { items.push((victim.clone(), format!("v-{}-{}", ep, i).into_bytes())); }
            if !honest_only {
                for _ in 0..if sparse { 5 } else { 3 } {
                    let r = next() % if sparse { 45 } else { 100 }; let b = next() % if sparse { 12 } else { 9 }; let val = format!("f-{}-{}", ep, next() % 1000).into_bytes();
                    let f = if r < 14 { Forged::seal(&victim, b, &val) } else if r < 26 { Forged::entry(&victim, b, &val) }
                            else if r < 30 { Forged { label: victim.clone(), block: b, seal_tag: true, role: 2 * b as u64, value: val } }                 // ordinary role under a seal tag
                            else if r < 34 { Forged { label: victim.clone(), block: b, seal_tag: false, role: 2 * b as u64 + 1, value: val } }            // sealing role under an entry tag
                            else if r < 38 { Forged { label: victim.clone(), block: b, seal_tag: next() % 2 == 0, role: (next() % 20) as u64, value: val } } // role of some other block
                            else { continue };
                    let cnt = per_addr.entry((f.block, f.seal_tag)).or_insert(0); if *cnt >= 3 { continue; } *cnt += 1; forged_n += 1; srv.forge.push(f);
                }
            }
            let msg = srv.append(&items); ep_n += 1; ep_ok += aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false) as usize;
            for t in ef_decode(&msg.tags, tb).unwrap() { tags.push((t, ep)); }
            let dg = srv.digest(); let (now, _) = ledger_oracle(&tags, &srv.leaves, &lh, tb, ep, nblocks); past.push(now.clone());
            let mut times = vec![ep]; for _ in 0..2 { times.push(1 + (next() as u64) % ep); }
            for &t in &times {
                let (oh, ob) = ledger_oracle(&tags, &srv.leaves, &lh, tb, t, nblocks); max_beta = max_beta.max(ob); assert!(2 * ob + 2 < nblocks, "reference table too small");
                // what was visible at the end of epoch t is exactly what the newest state shows with stamps <= t, and what was computed then
                mono += 1; if now.iter().filter(|x| x.1 <= t).cloned().collect::<Vec<_>>() != oh || past[t as usize] != oh { mono_bad += 1; }
                let pa = srv.lookup_at(&victim, true, t); let ra = verify_lookup_at(&p, tb, logb, &dg, &victim, &pa, true, t);
                let pn = srv.lookup_at(&victim, false, t); let rn = verify_lookup_at(&p, tb, logb, &dg, &victim, &pn, false, t);
                cmp += 2; probes_newest += pn.probes.len();
                let ok_a = ra == Some((oh.clone(), ob)); let ok_n = rn == Some((oh.iter().take(1).cloned().collect(), ob));
                if !(ok_a && ok_n) { bad += !ok_a as usize + !ok_n as usize; if first_bad.is_none() { first_bad = Some(format!("seed {} c {} epoch {} upto {}: oracle {} entries block {}; history {:?}; newest {:?}", seed, srv.c, ep, t, oh.len(), ob, ra.as_ref().map(|x| (x.0.len(), x.1)), rn.as_ref().map(|x| (x.0.len(), x.1)))); } }
                if t == ep && pn.probes.len() > 2 * (usize::BITS - ob.leading_zeros()) as usize + 2 { fallback += 1; }
                // entries of the epochs since..=t only (what an owner reads when it has already checked everything before `since`)
                let since = 1 + (next() as u64) % t; let want: Vec<Hit> = oh.iter().filter(|x| x.1 >= since).cloned().collect();
                let pr = srv.lookup_range(&victim, true, since, t); let rr = verify_lookup_range(&p, tb, logb, &dg, &victim, &pr, true, since, t);
                let pq = srv.lookup_range(&victim, false, since, t); let rq = verify_lookup_range(&p, tb, logb, &dg, &victim, &pq, false, since, t);
                rng_n += 2; rng_bad += (rr != Some((want.clone(), ob))) as usize + (rq != Some((want.iter().take(1).cloned().collect(), ob))) as usize; rng_saved += pa.probes.len() - pr.probes.len().min(pa.probes.len());
                // damaged proofs must be rejected, never accepted with another answer
                if t == ep {
                    let mut muts: Vec<(LProof, bool)> = Vec::new();
                    for all in [false, true] {
                        let base = if all { &pa } else { &pn }; let np = base.probes.len();
                        let mut x = base.clone(); x.probes.pop(); muts.push((x, all));
                        let mut x = base.clone(); x.probes.push(base.probes[next() % np].clone()); muts.push((x, all));
                        if np > 1 { let mut x = base.clone(); let i = next() % (np - 1); x.probes.swap(i, i + 1); muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if !x.probes[i].entries.is_empty() { let j = next() % x.probes[i].entries.len(); x.probes[i].entries.remove(j); muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if !x.probes[i].seals.is_empty() { let j = next() % x.probes[i].seals.len(); x.probes[i].seals.remove(j); muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if !x.probes[i].entries.is_empty() { x.probes[i].entries[0].vh[3] ^= 4; muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if !x.probes[i].seals.is_empty() { x.probes[i].seals[0].role ^= 1; muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if !x.probes[i].bucket.is_empty() { let j = next() % x.probes[i].bucket.len(); x.probes[i].bucket.remove(j); muts.push((x, all)); }
                        let mut x = base.clone(); let i = next() % np; if let Some(ix) = x.probes[i].index.as_mut() { if let Some(r) = ix.rows.iter_mut().flatten().next() { let j = next() % r.0.len(); r.0[j] ^= 1; muts.push((x, all)); } }
                    }
                    for (x, all) in &muts { if x == if *all { &pa } else { &pn } { continue; } mut_n += 1; mut_acc += verify_lookup_at(&p, tb, logb, &dg, &victim, x, *all, t).is_some() as usize; }
                }
            }
        }
    }
    println!("ledger-fuzz: {} servers ({} with forged leaves, {} forged leaves in total), {} epochs each, block sizes 1..3 | epochs accepted by the auditor with identical digests={}/{} | answers compared with the reference (history and newest value, at the newest and at earlier epochs)={} mismatches={} | earlier states reproduced from later ones={}/{} | answers restricted to a range of epochs compared with the reference={} mismatches={} (they needed {} probes fewer than the full histories) | damaged proofs accepted={}/{} | largest canonical block {} | newest-value lookups that had to fall back past the canonical block={} | mean probes per newest-value lookup {:.2}",
        seeds, (0..seeds).filter(|x| x % 4 != 3).count(), forged_n, epochs, ep_ok, ep_n, cmp, bad, mono - mono_bad, mono, rng_n, rng_bad, rng_saved, mut_acc, mut_n, max_beta, fallback, probes_newest as f64 * 2.0 / cmp as f64);
    if let Some(s) = first_bad { println!("ledger-fuzz first mismatch: {}", s); }
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
}
/// Lookup proofs of the tag ledger for an independent verifier (`verify_ledger.py`): honest and forged histories, newest value, full
/// history, earlier epochs, ranges of epochs, and damaged proofs, each with the Rust verifier's answer.
fn ledger_export(file: &str) {
    use ledger::*;
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 7, q: 20, b: 4 }; let (tb, m, logb) = (40usize, 110usize, 5usize);
    let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb);
    let mut rng = 0x0123_4567_89AB_CDEFu64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; (rng >> 11) as usize };
    let name = |s: &str| s.as_bytes().to_vec(); let epochs = 64u64; let mut cases: Vec<String> = Vec::new(); let (mut n_ok, mut n_rej) = (0usize, 0usize);
    let jopen = |o: &Opening| format!("{{\"pos\":{},\"lh\":\"{}\",\"vh\":\"{}\",\"epoch\":{},\"lpos\":{},\"role\":{},\"path\":[{}]}}", o.pos, hx(&o.lh), hx(&o.vh), o.epoch, o.lpos, o.role, o.path.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","));
    let jproof = |pf: &LProof| format!("[{}]", pf.probes.iter().map(|pr| format!("{{\"index\":{},\"bucket\":[{}],\"bpath\":[{}],\"seals\":[{}],\"entries\":[{}]}}",
        pr.index.as_ref().map(|x| jpath(x)).unwrap_or("null".into()), pr.bucket.iter().map(|t| format!("[{},{},{}]", t.0, t.1, t.2)).collect::<Vec<_>>().join(","),
        pr.bpath.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","), pr.seals.iter().map(|o| jopen(o)).collect::<Vec<_>>().join(","), pr.entries.iter().map(|o| jopen(o)).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","));
    let jdg = |d: &LDigest| format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size, d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, hx(h))).collect::<Vec<_>>().join(","), hx(&d.pend_root), hx(&d.ph), d.index.as_ref().map(|x| jdigest(x)).unwrap_or("null".into()));
    for ep in 1..=epochs {
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..7).map(|k| (format!("pad-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        items.push((name("heavy"), format!("h-{}", ep).into_bytes()));
        for i in 0..[0, 1, 1, 2, 4][next() % 5] { items.push((name("multi"), format!("m-{}-{}", ep, i).into_bytes())); }
        if ep % 9 == 2 { items.push((name("rare"), format!("r-{}", ep).into_bytes())); }
        if ep % 3 == 0 { items.push((name("forged"), format!("f-{}", ep).into_bytes())); }
        // a dishonest server: seals out of order, entries in blocks ahead, leaves whose role does not fit their tag
        if ep % 4 == 1 { let b = next() % 7; let val = format!("x-{}", ep).into_bytes(); let v = name("forged");
            srv.forge.push(match next() % 4 { 0 => Forged::seal(&v, b, &val), 1 => Forged::entry(&v, b, &val), 2 => Forged { label: v.clone(), block: b, seal_tag: true, role: 2 * b as u64, value: val }, _ => Forged { label: v.clone(), block: b, seal_tag: false, role: (next() % 9) as u64, value: val } }); }
        let msg = srv.append(&items); assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
        if ep % 8 != 0 && ep != epochs { continue; }
        let dg = srv.digest();
        for l in ["heavy", "multi", "rare", "forged", "pad-3-1", "absent"] {
            let lab = name(l); let t = 1 + (next() as u64) % ep; let s0 = 1 + (next() as u64) % t;
            for (all, since, upto) in [(false, 0, ep), (true, 0, ep), (false, 0, t), (true, 0, t), (true, s0, t), (false, s0, ep)] {
                let pf = srv.lookup_range(&lab, all, since, upto);
                let mut variants: Vec<(LProof, &str)> = vec![(pf.clone(), "intact")];
                if all && since == 0 && upto == ep {
                    let np = pf.probes.len();
                    let mut x = pf.clone(); x.probes.pop(); variants.push((x, "last probe removed"));
                    if np > 1 { let mut x = pf.clone(); x.probes.swap(0, 1); variants.push((x, "probes swapped")); }
                    if let Some(i) = pf.probes.iter().position(|pr| !pr.entries.is_empty()) { let mut x = pf.clone(); x.probes[i].entries.remove(0); variants.push((x, "entry opening removed"));
                        let mut x = pf.clone(); x.probes[i].entries[0].vh[5] ^= 1; variants.push((x, "value changed")); let mut x = pf.clone(); x.probes[i].entries[0].role ^= 1; variants.push((x, "role changed")); }
                    if let Some(i) = pf.probes.iter().position(|pr| !pr.seals.is_empty()) { let mut x = pf.clone(); x.probes[i].seals.remove(0); variants.push((x, "seal opening removed")); }
                    if let Some(i) = pf.probes.iter().position(|pr| !pr.bucket.is_empty()) { let mut x = pf.clone(); x.probes[i].bucket.remove(0); variants.push((x, "bucket item removed")); }
                }
                for (x, what) in &variants {
                    let r = verify_lookup_range(&p, tb, logb, &dg, &lab, x, all, since, upto);
                    if r.is_some() { n_ok += 1; } else { n_rej += 1; }
                    let rj = r.map(|(h, beta)| format!("{{\"hits\":[{}],\"beta\":{}}}", h.iter().map(|y| format!("[{},{},\"{}\"]", y.0, y.1, hx(&y.2))).collect::<Vec<_>>().join(","), beta)).unwrap_or("null".into());
                    cases.push(format!("{{\"digest\":{},\"label\":\"{}\",\"all\":{},\"since\":{},\"upto\":{},\"what\":\"{}\",\"proof\":{},\"rust\":{}}}", jdg(&dg), l, all, since, upto, what, jproof(x), rj));
                }
            }
        }
    }
    let out = format!("{{\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"q\":{},\"deg\":{},\"tb\":{},\"logb\":{},\"max_blocks_log\":{},\"cases\":[\n{}\n]}}\n", p.rho, p.a, p.j0, p.g, p.b, p.q, gf::DEG, tb, logb, MAX_BLOCKS_LOG.load(std::sync::atomic::Ordering::Relaxed), cases.join(",\n"));
    std::fs::write(file, out).expect("write"); println!("wrote {}: {} proofs ({} accepted by the Rust verifier, {} rejected)", file, cases.len(), n_ok, n_rej);
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
}
/// Tag ledger with heavily updated labels (many blocks): newest value, full history, direct answers about earlier epochs, proof sizes,
/// and attacks on the block and seal rules.  usage: ledgerkt [C]
fn ledger_kt(a: &[String]) {
    use ledger::*; use std::collections::{HashMap, HashSet};
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 7, q: 20, b: 4 }; let (tb, m, logb) = (40usize, 600usize, 6usize);
    let mut srv = Ledger::new(p, tb, m, logb); if let Some(c) = a.first() { srv.c = c.parse().unwrap(); } let c = srv.c; let mut aud = Auditor::new(p, tb, logb);
    let mut truth: Vec<Vec<(u64, Vec<u8>)>> = Vec::new(); let name = |u: usize| format!("user-{}", u).into_bytes();
    let mut rng = 0x1357_9BDF_2468_ACE1u64; let mut next = move || { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; rng as usize };
    let epochs = 260u64; let (mut ok_ep, mut nl, mut ok_latest, mut ok_hist, mut ok_asof, mut n_asof, mut bytes, mut asof_probes) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut snaps: Vec<(u64, HashMap<usize, Vec<Hit>>)> = Vec::new();    // (epoch, full histories then)
    let read_at = |s: &Ledger, u: usize, all: bool, t: u64| { let pf = s.lookup_at(&name(u), all, t); let r = verify_lookup_at(&p, tb, logb, &s.digest(), &name(u), &pf, all, t); (r, pf.bytes(), pf.probes.len()) };
    let read = |s: &Ledger, u: usize, all: bool| read_at(s, u, all, s.epoch);
    let strip = |h: &[Hit]| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>();
    for ep in 1..=epochs {
        let mut items = Vec::new(); let mut seen: HashSet<usize> = HashSet::new();
        for k in 0..40 {
            let u = if k == 0 && !truth.is_empty() { 0 } else if truth.len() < 8 || next() % 100 < 40 { truth.push(Vec::new()); truth.len() - 1 } else { let r = (next() % 1_000_000) as f64 / 1e6; ((truth.len() as f64) * r.powi(6)) as usize };
            if !seen.insert(u) { continue; }
            // user 1 sometimes writes several entries in one epoch
            let reps = if u == 1 { 1 + next() % 4 } else { 1 };
            for i in 0..reps { let v = format!("key-{}-{}-{}", u, ep, i).into_bytes(); items.push((name(u), v.clone())); truth[u].push((ep, v)); }
        }
        ok_ep += aud.step(&srv.append(&items)).map(|d| d.same(&srv.digest())).unwrap_or(false) as usize;
        let mut sample: Vec<usize> = (0..6).collect(); for _ in 0..10 { sample.push(next() % truth.len()); } sample.push(truth.len() + 5);
        for &u in &sample {
            let hist: Vec<(u64, [u8; 32])> = if u < truth.len() { truth[u].iter().rev().map(|(e, x)| (*e, value_hash(x))).collect() } else { Vec::new() };
            let (r1, b1, _) = read(&srv, u, false); let (r2, _, _) = read(&srv, u, true);
            nl += 1; bytes += b1;
            ok_latest += (r1.map(|h| strip(&h.0)) == Some(hist.iter().take(1).cloned().collect())) as usize;
            ok_hist += (r2.map(|h| strip(&h.0)) == Some(hist.clone())) as usize;
            // the state at the end of an earlier epoch t, proved directly against the newest digest
            let t = 1 + (next() as u64) % ep; let then: Vec<(u64, [u8; 32])> = hist.iter().filter(|x| x.0 <= t).cloned().collect();
            let (r3, _, p3) = read_at(&srv, u, false, t); let (r4, _, _) = read_at(&srv, u, true, t); n_asof += 2; asof_probes += p3;
            ok_asof += (r3.map(|h| strip(&h.0)) == Some(then.iter().take(1).cloned().collect())) as usize + (r4.map(|h| strip(&h.0)) == Some(then)) as usize;
        }
        if ep % 50 == 0 { let mut hm = HashMap::new(); for u in 0..truth.len().min(60) { hm.insert(u, read(&srv, u, true).0.unwrap().0); } snaps.push((ep, hm)); }
    }
    // answers given at earlier digests against the final digest restricted to the epochs of that time
    let (mut cmp, mut same) = (0usize, 0usize);
    for (e0, hm) in &snaps { for (u, then) in hm { let now = read_at(&srv, *u, true, *e0).0.unwrap().0; cmp += 1; same += (&now == then) as usize; } }
    println!("ledger-kt: block size {} | epochs ok={}/{} leaves={} users={} | newest ok={}/{} full history ok={}/{} | state at a random earlier epoch (newest and history, proved against the newest digest) ok={}/{} with {:.1} probes on average | answers of {} earlier digests reproduced from the final one={}/{} | newest-value proof mean {} bytes",
        c, ok_ep, epochs, srv.mmr.size(), truth.len(), ok_latest, nl, ok_hist, nl, ok_asof, n_asof, asof_probes as f64 * 2.0 / n_asof as f64, snaps.len(), same, cmp, bytes / nl);
    let mut by: Vec<usize> = (0..truth.len()).collect(); by.sort_by_key(|u| truth[*u].len()); let mut shown = HashSet::new();
    for &u in by.iter().rev() { let v = truth[u].len(); let key = if v < c { 1 } else { v.next_power_of_two() }; if !shown.insert(key) || shown.len() > 8 { continue; }
        let (r1, b1, p1) = read(&srv, u, false); let (_, b2, p2) = read(&srv, u, true);
        let since = epochs - 9; let pm = srv.lookup_range(&name(u), true, since, epochs); let rm = verify_lookup_range(&p, tb, logb, &srv.digest(), &name(u), &pm, true, since, epochs);
        let want: Vec<(u64, [u8; 32])> = truth[u].iter().rev().filter(|x| x.0 >= since).map(|(e, x)| (*e, value_hash(x))).collect();
        println!("ledger-kt sizes: {:>4} entries -> canonical block {:>3}; newest value: {:>2} probes, {:>6} bytes; full history: {:>3} probes, {:>7} bytes; entries of the last 10 epochs ({:>2}, correct={}): {:>2} probes, {:>6} bytes", v, r1.map(|x| x.1).unwrap_or(999), p1, b1, p2, b2, want.len(), rm.map(|h| strip(&h.0)) == Some(want.clone()), pm.probes.len(), pm.bytes()); }
    // --- an entry placed one block too far must stay invisible, also after the earlier block is sealed
    let fresh = |k: usize| truth.len() + 100 + k; let hist = |s: &Ledger, u: usize| read(s, u, true).0.map(|x| x.0);
    let step = |s: &mut Ledger, a: &mut Auditor, extra: &[(usize, &str)], n: usize| -> bool { let mut it: Vec<(Vec<u8>, Vec<u8>)> = (0..5).map(|k| (format!("pad-{}-{}", n, k).into_bytes(), b"v".to_vec())).collect(); for (u, val) in extra { it.push((name(*u), val.as_bytes().to_vec())); } a.step(&s.append(&it)).map(|d| d.same(&s.digest())).unwrap_or(false) };
    { let (mut s, mut a) = (srv.clone(), aud.clone()); let v = fresh(0); let mut acc = true; let mut counts = Vec::new(); let mut n = 0;
      for k in 0..c - 1 { n += 1; acc &= step(&mut s, &mut a, &[(v, &format!("v{}", k))], n); } counts.push(hist(&s, v).map(|h| h.len()));
      s.preplace = Some(name(v)); n += 1; acc &= step(&mut s, &mut a, &[(v, "preplaced")], n); s.preplace = None; counts.push(hist(&s, v).map(|h| h.len()));
      n += 1; acc &= step(&mut s, &mut a, &[(v, "v-sealing")], n); counts.push(hist(&s, v).map(|h| h.len()));
      n += 1; acc &= step(&mut s, &mut a, &[(v, "v-next-block")], n); counts.push(hist(&s, v).map(|h| h.len()));
      let leaked = hist(&s, v).unwrap().iter().any(|x| x.2 == value_hash(b"preplaced"));
      println!("ledger-kt entry placed one block too far: auditor accepted all={} | visible entries after {} honest entries / after the misplaced one / after block 0 is sealed / after one more={:?} (expected [{}, {}, {}, {}]) | misplaced entry ever shown={}", acc, c - 1, counts.iter().map(|x| x.unwrap_or(999)).collect::<Vec<_>>(), c - 1, c - 1, c, c + 1, leaked); }
    // --- forged seals: the server closes blocks the owner never filled and steers readers to a block of its choice
    { let (mut s, mut a) = (srv.clone(), aud.clone()); let v = fresh(1); let mut acc = true; let mut n = 100;
      for k in 0..c.max(2) - 1 { n += 1; acc &= step(&mut s, &mut a, &[(v, &format!("v{}", k))], n); }
      let b0 = read(&s, v, false).0.unwrap().1; let h0 = hist(&s, v).unwrap(); let e0 = s.epoch;
      // (i) an entry hidden three blocks ahead before that block can be reached
      s.forge.push(Forged::entry(&name(v), b0 + 3, b"hidden-early")); n += 1; acc &= step(&mut s, &mut a, &[], n); let h1 = hist(&s, v).unwrap();
      // (ii) the next three seals forged in one epoch: the canonical block jumps by three
      for b in b0..b0 + 3 { s.forge.push(Forged::seal(&name(v), b, format!("forged-seal-{}", b - b0).as_bytes())); } n += 1; acc &= step(&mut s, &mut a, &[], n);
      let (l2, _, _) = read(&s, v, false); let (l2, beta2) = l2.unwrap(); let h2 = hist(&s, v).unwrap();
      // (iii) an entry appended to the new canonical block is what every reader gets
      s.forge.push(Forged::entry(&name(v), b0 + 3, b"attacker-key")); n += 1; acc &= step(&mut s, &mut a, &[], n);
      let (l3, _, _) = read(&s, v, false); let (l3, beta3) = l3.unwrap(); let h3 = hist(&s, v).unwrap();
      let old_ok = [&h1, &h2, &h3].iter().all(|h| h.iter().filter(|x| x.1 <= e0).cloned().collect::<Vec<_>>() == h0);
      let early_shown = [&h1, &h2, &h3].iter().any(|h| h.iter().any(|x| x.2 == value_hash(b"hidden-early")));
      println!("ledger-kt forged seals: auditor accepted all={} | canonical block before / after forging three seals / after the attacker's entry = {} / {} / {} | newest value after forging is the last forged sealing leaf: {} | after the attacker's entry it is the attacker's key: {} | the owner's history then shows {} entries it did not write | newest value equals the first entry of the history in every state={} | earlier answers unchanged in all later digests={} | entry hidden ahead of time ever shown={}",
          acc, b0, beta2, beta3, l2.first().map(|x| x.2 == value_hash(b"forged-seal-2")).unwrap_or(false), l3.first().map(|x| x.2 == value_hash(b"attacker-key")).unwrap_or(false), h3.len() - h0.len(), l2.first() == h2.first() && l3.first() == h3.first(), old_ok, early_shown); }
    // --- a seal forged out of order: block 1 is sealed before the owner fills block 0
    { let (mut s, mut a) = (srv.clone(), aud.clone()); let v = fresh(2); let mut acc = true; let mut n = 200;
      for k in 0..c - 1 { n += 1; acc &= step(&mut s, &mut a, &[(v, &format!("v{}", k))], n); }
      s.forge.push(Forged::seal(&name(v), 1, b"early-seal")); n += 1; acc &= step(&mut s, &mut a, &[], n);
      let h1 = hist(&s, v).unwrap(); let b1 = read(&s, v, false).0.unwrap().1;
      n += 1; acc &= step(&mut s, &mut a, &[(v, "owner-last-of-block-0")], n);             // the owner's entry that seals block 0
      let (l2, _, p2) = read(&s, v, false); let (l2, b2) = l2.unwrap(); let h2 = hist(&s, v).unwrap();
      n += 1; acc &= step(&mut s, &mut a, &[(v, "owner-next")], n);                        // the honest writer continues in block 1, which is already sealed
      let (l3, _, _) = read(&s, v, false); let (l3, b3) = l3.unwrap(); let h3 = hist(&s, v).unwrap();
      println!("ledger-kt seal forged out of order: auditor accepted all={} | canonical block after the early seal / after the owner seals block 0 / after the owner's next entry = {} / {} / {} | visible entries = {} / {} / {} of the owner's {} / {} / {} | newest value equals the first entry of the history in every state={} ({} probes) | forged seal ever shown as an entry={}",
          acc, b1, b2, b3, h1.len(), h2.len(), h3.len(), c - 1, c, c + 1, l2.first() == h2.first() && l3.first() == h3.first(), p2, h3.iter().any(|x| x.2 == value_hash(b"early-seal"))); }
    // --- leaves whose role does not fit the tag they are listed under
    { let (mut s, mut a) = (srv.clone(), aud.clone()); let v = fresh(3); let mut acc = true; let mut n = 300;
      n += 1; acc &= step(&mut s, &mut a, &[(v, "v0")], n);
      s.forge.push(Forged { label: name(v), block: 0, seal_tag: true, role: 0, value: b"entry-role-under-seal-tag".to_vec() });
      s.forge.push(Forged { label: name(v), block: 0, seal_tag: false, role: 1, value: b"seal-role-under-entry-tag".to_vec() });
      s.forge.push(Forged { label: name(v), block: 0, seal_tag: false, role: 2, value: b"role-of-block-1-under-tag-of-block-0".to_vec() });
      n += 1; acc &= step(&mut s, &mut a, &[], n);
      let (l, _, _) = read(&s, v, false); let (l, b) = l.unwrap(); let h = hist(&s, v).unwrap();
      println!("ledger-kt leaves with a role that does not fit their tag: auditor accepted all={} | canonical block stays {} | visible entries={} (expected 1) | newest is the owner's entry={}", acc, b, h.len(), l.first().map(|x| x.2 == value_hash(b"v0")).unwrap_or(false)); }
    // --- tampering with multi-probe proofs of the heaviest user
    let heavy = *by.last().unwrap(); let dg = srv.digest();
    let chk = |pf: &LProof, all: bool| verify_lookup(&p, tb, logb, &dg, &name(heavy), pf, all).is_some();
    let base = srv.lookup(&name(heavy), false); let np = base.probes.len();
    let mut t1 = srv.lookup(&name(heavy), false); t1.probes.pop();
    let mut t2 = srv.lookup(&name(heavy), false); let extra = srv.lookup(&name(truth.len() + 9), false).probes.remove(0); t2.probes.push(extra);
    let mut t3 = srv.lookup(&name(heavy), false); t3.probes[0].seals.pop();
    let mut t4 = srv.lookup(&name(heavy), false); t4.probes.swap(0, 1);
    let mut t5 = srv.lookup(&name(heavy), false); match t5.probes.iter().rposition(|x| !x.entries.is_empty()) { Some(lp) => t5.probes[lp].entries.clear(), None => { let sp = t5.probes.iter().rposition(|x| !x.seals.is_empty()).unwrap(); t5.probes[sp].seals.clear(); } }
    let mut t6 = srv.lookup(&name(heavy), false); let sp = t6.probes.iter().position(|x| !x.seals.is_empty()).unwrap(); t6.probes[sp].seals[0].epoch ^= 1;
    let t7 = srv.lookup_at(&name(heavy), false, dg.epoch - 1);
    println!("ledger-kt multi-probe proof ({} probes): untouched accepted={} | last probe removed={} | extra probe appended={} | a seal leaf withheld={} | two probes swapped={} | newest entry withheld={} | seal leaf altered={} | proof for the previous epoch presented as the newest={}",
        np, chk(&base, false), chk(&t1, false), chk(&t2, false), chk(&t3, false), chk(&t4, false), chk(&t5, false), chk(&t6, false), chk(&t7, false));
    // --- the window sets used by the reader agree with a direct simulation of the search
    let mut ok_sets = true;
    for b in 0..600usize { let (plus, minus) = path_sets(b); let sealed = |s: usize| s < b;
        let res = if !sealed(0) { 0 } else { let mut k = 1; let (mut lo, mut hi); loop { let g = (1usize << k) - 1; if !sealed(g) { lo = (1usize << (k - 1)) - 1; hi = g; break; } k += 1; } while hi - lo > 1 { let mid = (lo + hi) / 2; if sealed(mid) { lo = mid; } else { hi = mid; } } hi };
        ok_sets &= res == b && plus.iter().all(|s| *s < b) && minus.iter().all(|s| *s >= b) && minus.contains(&b) && (b == 0 || plus.contains(&(b - 1))); }
    println!("ledger-kt search-path sets consistent for blocks 0..599: {}", ok_sets);
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
}
fn hx(h: &[u8; 32]) -> String { h.iter().map(|b| format!("{:02x}", b)).collect() }
fn jdigest(d: &dict::Digest) -> String {
    format!("{{\"epoch\":{},\"roots\":[{}],\"pins\":[{}],\"groots\":[{}],\"lpins\":[{}],\"fin\":[{}]}}", d.epoch,
        d.roots.iter().map(|r| r.map(|h| format!("\"{}\"", hx(&h))).unwrap_or("null".into())).collect::<Vec<_>>().join(","),
        d.pins.iter().map(|v| v.map(|e| format!("{:?}", e.0)).unwrap_or("null".into())).collect::<Vec<_>>().join(","),
        d.groots.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","),
        d.lpins.iter().map(|e| format!("{:?}", e.0)).collect::<Vec<_>>().join(","),
        d.fin.iter().map(|e| format!("{:?}", e.0)).collect::<Vec<_>>().join(","))
}
fn jpath(p: &dict::Path) -> String {
    format!("{{\"ops\":[{}],\"rows\":[{}]}}",
        p.ops.iter().map(|(c, pt)| format!("{{\"coset\":[{}],\"path\":[{}]}}", c.iter().map(|e| format!("{:?}", e.0)).collect::<Vec<_>>().join(","), pt.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","),
        p.rows.iter().map(|r| match r { None => "null".to_string(), Some((row, pt)) => format!("{{\"row\":{:?},\"path\":[{}]}}", row, pt.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(",")) }).collect::<Vec<_>>().join(","))
}
/// write honest and attacked lookup proofs for an independent verifier
fn export(file: &str) {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mk = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("x{}-{}", ep, k % (n - 3)).into_bytes(), format!("val{}-{}", ep, k).into_bytes())).collect() };
    let mut out = Vec::new();
    for mode in 0..3 {   // 0 honest, 1 one corrupted row (adaptive), 2 occupancy flag stored as 1 + p (non-canonical encoding of the same field element)
        let attacked = mode > 0;
        let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None;
        for ep in 1..=9u64 { let t = d.append(&mk(ep, 55), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
        if mode == 1 { d.strict = false; d.adaptive = true; d.attack = Some(b"x10-7".to_vec()); }
        if mode == 2 { d.attack = Some(b"x10-7".to_vec()); d.attack_kind = 5; }
        let t = d.append(&mk(10, 55), false); let dg = d.digest(); let audit = dict::verify_transition(&p, prev.as_ref(), &dg, &t);
        let mut cases = Vec::new();
        for l in ["x10-7", "x10-1", "x3-0", "x7-51", "ghost"] {
            let pf = d.lookup(l.as_bytes()); let r = dict::verify_lookup(&p, &dg, l.as_bytes(), &pf);
            let hits = r.as_ref().map(|h| format!("[{}]", h.iter().map(|x| format!("[{},{},{:?}]", x.epoch, x.level, x.vh)).collect::<Vec<_>>().join(","))).unwrap_or("null".into());
            cases.push(format!("{{\"label\":\"{}\",\"rust_hits\":{},\"proof\":{}}}", l, hits, jpath(&pf)));
        }
        out.push(format!("{{\"mode\":{},\"attacked\":{},\"epoch_audit_accepted\":{},\"digest\":{},\"cases\":[{}]}}", mode, attacked, audit, jdigest(&dg), cases.join(",")));
    }
    let js = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"runs\":[{}]}}", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, out.join(","));
    std::fs::write(file, js).unwrap(); println!("wrote {}", file);
}
/// Theorem, part 2: what was visible at epoch t is exactly what the latest digest shows with stamp <= t
fn history() {
    use std::collections::HashMap;
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let mut labels: Vec<String> = Vec::new();
    let mut snaps: Vec<(u64, HashMap<String, Vec<dict::Hit>>)> = Vec::new();
    for ep in 1..=28u64 {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..45).map(|k| { let l = if k % 5 == 0 && labels.len() > 30 { labels[(ep as usize * 31 + k * 17) % labels.len()].clone() } else { format!("h{}-{}", ep, k) };
            if !labels.contains(&l) { labels.push(l.clone()); } (l.into_bytes(), format!("val{}", ep).into_bytes()) }).collect();
        let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
        if ep % 7 == 0 { let mut m = HashMap::new(); for l in &labels { m.insert(l.clone(), dict::verify_lookup(&p, &dg, l.as_bytes(), &d.lookup(l.as_bytes())).unwrap()); } snaps.push((ep, m)); }
        prev = Some(dg);
    }
    let dg = prev.unwrap(); let (mut cmp, mut same) = (0usize, 0usize);
    for (ep, m) in &snaps { for l in &labels {
        let now: Vec<(u64, [u64; 4])> = dict::verify_lookup(&p, &dg, l.as_bytes(), &d.lookup(l.as_bytes())).unwrap().into_iter().filter(|h| h.epoch <= *ep).map(|h| (h.epoch, h.vh)).collect();
        let then: Vec<(u64, [u64; 4])> = m.get(l).map(|v| v.iter().map(|h| (h.epoch, h.vh)).collect()).unwrap_or_default();
        cmp += 1; same += (now == then) as usize; } }
    println!("history: {} (label, past epoch) pairs; latest digest filtered by stamp equals the past answer in {}", cmp, same);
}
/// flip every single element of a lookup proof and many elements of a transition proof; all must be rejected
fn fuzz() {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 20, b: 4 };
    let mut d = dict::Dict::new(p); let mut prev: Option<dict::Digest> = None; let mut last = None;
    for ep in 0..9 { let items: Vec<(Vec<u8>, Vec<u8>)> = (0..70).map(|k| (format!("f{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); if ep < 8 { prev = Some(dg); } else { last = Some((dg, t)); } }
    let (dg, mut t) = last.unwrap(); let (mut tried, mut accepted) = (0usize, 0usize);
    for label in ["f3-7", "f8-1", "nobody"] {
        let base = dict::verify_lookup(&p, &dg, label.as_bytes(), &d.lookup(label.as_bytes())).expect("honest lookup");
        let mut pf = d.lookup(label.as_bytes());
        for i in 0..pf.ops.len() {
            for k in 0..pf.ops[i].0.len() { pf.ops[i].0[k].0[0] ^= 1; tried += 1; accepted += dict::verify_lookup(&p, &dg, label.as_bytes(), &pf).is_some() as usize; pf.ops[i].0[k].0[0] ^= 1; }
            for k in 0..pf.ops[i].1.len() { pf.ops[i].1[k][5] ^= 1; tried += 1; accepted += dict::verify_lookup(&p, &dg, label.as_bytes(), &pf).is_some() as usize; pf.ops[i].1[k][5] ^= 1; }
        }
        for i in 0..pf.rows.len() { if pf.rows[i].is_none() { continue; }
            let (nv, nh) = { let r = pf.rows[i].as_ref().unwrap(); (r.0.len(), r.1.len()) };
            for k in 0..nv { pf.rows[i].as_mut().unwrap().0[k] ^= 1; tried += 1; accepted += dict::verify_lookup(&p, &dg, label.as_bytes(), &pf).is_some() as usize; pf.rows[i].as_mut().unwrap().0[k] ^= 1; }
            for k in 0..nh { pf.rows[i].as_mut().unwrap().1[k][9] ^= 1; tried += 1; accepted += dict::verify_lookup(&p, &dg, label.as_bytes(), &pf).is_some() as usize; pf.rows[i].as_mut().unwrap().1[k][9] ^= 1; }
            let saved = pf.rows[i].take(); tried += 1; accepted += dict::verify_lookup(&p, &dg, label.as_bytes(), &pf).is_some() as usize; pf.rows[i] = saved;
        }
        assert!(dict::verify_lookup(&p, &dg, label.as_bytes(), &pf) == Some(base));
    }
    println!("fuzz lookup proofs: mutations={} accepted={}", tried, accepted);
    let (mut tried, mut accepted) = (0usize, 0usize);
    let mut chk = |t: &dict::Transition, dg: &dict::Digest| { tried += 1; accepted += dict::verify_transition(&p, prev.as_ref(), dg, t) as usize; };
    for n in 0..t.merge.tabs.len() {
        for k in 0..t.merge.tabs[n].ev_main.len() { t.merge.tabs[n].ev_main[k].0[1] ^= 1; chk(&t, &dg); t.merge.tabs[n].ev_main[k].0[1] ^= 1; }
        for k in 0..t.merge.tabs[n].ev_w.len() { t.merge.tabs[n].ev_w[k].0[0] ^= 1; chk(&t, &dg); t.merge.tabs[n].ev_w[k].0[0] ^= 1; }
        t.merge.tabs[n].ev_q.0[0] ^= 1; chk(&t, &dg); t.merge.tabs[n].ev_q.0[0] ^= 1;
        t.merge.tabs[n].w0.0[0] ^= 1; chk(&t, &dg); t.merge.tabs[n].w0.0[0] ^= 1;
    }
    t.merge.aux_root[0] ^= 1; chk(&t, &dg); t.merge.aux_root[0] ^= 1;
    t.merge.q_root[0] ^= 1; chk(&t, &dg); t.merge.q_root[0] ^= 1;
    for qn in 0..3 { for k in 0..t.merge.queries[qn].pa.len() { t.merge.queries[qn].pa[k][2] ^= 1; chk(&t, &dg); t.merge.queries[qn].pa[k][2] ^= 1; }
        for k in 0..t.merge.queries[qn].pq.len() { t.merge.queries[qn].pq[k][2] ^= 1; chk(&t, &dg); t.merge.queries[qn].pq[k][2] ^= 1; } }
    for k in 0..t.merge.fin.len() { t.merge.fin[k].0[0] ^= 1; chk(&t, &dg); t.merge.fin[k].0[0] ^= 1; }
    for k in 1..t.merge.groots.len() { t.merge.groots[k][0] ^= 1; chk(&t, &dg); t.merge.groots[k][0] ^= 1; }
    for qn in 0..3 { let nl = t.merge.queries[qn].rows.len();
        for l in 0..nl { for r in 0..t.merge.queries[qn].rows[l].len() {
            for k in 0..t.merge.queries[qn].rows[l][r].main.len() { t.merge.queries[qn].rows[l][r].main[k] ^= 1; chk(&t, &dg); t.merge.queries[qn].rows[l][r].main[k] ^= 1; }
            for k in 0..t.merge.queries[qn].rows[l][r].aux.len() { t.merge.queries[qn].rows[l][r].aux[k] ^= 1; chk(&t, &dg); t.merge.queries[qn].rows[l][r].aux[k] ^= 1; }
            for k in 0..t.merge.queries[qn].rows[l][r].q.len() { t.merge.queries[qn].rows[l][r].q[k] ^= 1; chk(&t, &dg); t.merge.queries[qn].rows[l][r].q[k] ^= 1; }
        } }
        for l in 0..t.merge.queries[qn].ops.len() { for k in 0..t.merge.queries[qn].ops[l].0.len() { t.merge.queries[qn].ops[l].0[k].0[1] ^= 1; chk(&t, &dg); t.merge.queries[qn].ops[l].0[k].0[1] ^= 1; } }
    }
    for qn in 0..3 { for l in 0..t.audit.paths[qn].ops.len() { for k in 0..t.audit.paths[qn].ops[l].0.len() { t.audit.paths[qn].ops[l].0[k].0[0] ^= 1; chk(&t, &dg); t.audit.paths[qn].ops[l].0[k].0[0] ^= 1; } }
        for l in 0..t.audit.paths[qn].rows.len() { if let Some(n) = t.audit.paths[qn].rows[l].as_ref().map(|r| r.0.len()) { for k in 0..n { t.audit.paths[qn].rows[l].as_mut().unwrap().0[k] ^= 1; chk(&t, &dg); t.audit.paths[qn].rows[l].as_mut().unwrap().0[k] ^= 1; } } } }
    t.batch_root[3] ^= 1; chk(&t, &dg); t.batch_root[3] ^= 1;
    let mut dg2 = dg.clone();
    for i in 0..dg2.roots.len() { if let Some(r) = dg2.roots[i].as_mut() { r[1] ^= 1; } else { dg2.roots[i] = Some([1u8; 32]); } chk(&t, &dg2); dg2.roots[i] = dg.roots[i]; }
    for i in 1..dg2.groots.len() { dg2.groots[i][1] ^= 1; chk(&t, &dg2); dg2.groots[i][1] ^= 1; }
    for i in 0..dg2.fin.len() { dg2.fin[i].0[0] ^= 1; chk(&t, &dg2); dg2.fin[i].0[0] ^= 1; }
    dg2.epoch += 1; chk(&t, &dg2); dg2.epoch -= 1;
    chk(&t, &dg2);
    println!("fuzz transition proof: mutations={} accepted={} (the last one is the unmodified proof and must be accepted)", tried, accepted);
}
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    // Chain-audit policy (dict::suffix_allowed): below the unique-decoding bound every chain audit is a full one.  The built-in tests use
    // tiny query counts and are allowed to exercise suffix audits; benchmark commands are not, unless FOLDLOG_TOY=1 says so.
    if std::env::var("FOLDLOG_FULL_AUDITS").map(|v| v == "1").unwrap_or(false) { dict::FULL_AUDITS.store(true, std::sync::atomic::Ordering::Relaxed); }
    let builtin = ["campaign", "fuzz", "history", "export", "noncanonical", "sumshift", "ambiguity", "chainamb", "kt", "ledger", "ledgerkt", "ledgerfuzz", "ledgerexport", "review", "reviewb", "reviewd", "auditexport", "ledgerauditexport", "spanexport", "reviewf", "reviewh", "reviewi", "reviewj"];
    if a.first().map(|c| builtin.contains(&c.as_str())).unwrap_or(true) || std::env::var("FOLDLOG_TOY").map(|v| v == "1").unwrap_or(false) { dict::TOY.store(true, std::sync::atomic::Ordering::Relaxed); }
    if a.first().map(|s| s == "reviewh").unwrap_or(false) { review_h::run(&a[1..]); } else if a.first().map(|s| s == "reviewi").unwrap_or(false) { review_i::run(&a[1..]); } else if a.first().map(|s| s == "reviewj").unwrap_or(false) { review_j::run(&a[1..]); } else if a.first().map(|s| s == "bench").unwrap_or(false) { bench(&a[1..]); } else if a.first().map(|s| s == "campaign").unwrap_or(false) { campaign(a[1].parse().unwrap()); } else if a.first().map(|s| s == "fuzz").unwrap_or(false) { fuzz(); } else if a.first().map(|s| s == "history").unwrap_or(false) { history(); } else if a.first().map(|s| s == "export").unwrap_or(false) { export(&a[1]); } else if a.first().map(|s| s == "ablate").unwrap_or(false) { ablate(&a[1..]); } else if a.first().map(|s| s == "kernel").unwrap_or(false) { kernel(&a[1..]); } else if a.first().map(|s| s == "ambiguity").unwrap_or(false) { ambiguity(&a[1..]); } else if a.first().map(|s| s == "chainamb").unwrap_or(false) { chain_ambiguity(&a[1..]); } else if a.first().map(|s| s == "auditexport").unwrap_or(false) { audit_export(&a[1], &a[2..]); } else if a.first().map(|s| s == "reviewb").unwrap_or(false) { review_b::run(&a[1..]); } else if a.first().map(|s| s == "reviewd").unwrap_or(false) { review_d::run(&a[1..]); } else if a.first().map(|s| s == "reviewf").unwrap_or(false) { review_f::run(&a[1..]); } else if a.first().map(|s| s == "ledgerauditexport").unwrap_or(false) { ledger_audit_export(&a[1]); } else if a.first().map(|s| s == "spanexport").unwrap_or(false) { span_export(&a[1]); } else if a.first().map(|s| s == "review").unwrap_or(false) { match a[1].as_str() { "ties" => review::ties(&a[2]), "fin" => review::fin_encoding(&a[2]), "misc" => review::misc(), _ => review::extra(&a[1..]) } } else if a.first().map(|s| s == "kt").unwrap_or(false) { kt(&a[1..]); } else if a.first().map(|s| s == "catchup").unwrap_or(false) { catchup(&a[1..]); } else if a.first().map(|s| s == "noncanonical").unwrap_or(false) { noncanonical(); } else if a.first().map(|s| s == "sumshift").unwrap_or(false) { sumshift(); } else if a.first().map(|s| s == "ledger").unwrap_or(false) { ledger_test(); } else if a.first().map(|s| s == "ledgerkt").unwrap_or(false) { ledger_kt(&a[1..]); } else if a.first().map(|s| s == "ledgerexport").unwrap_or(false) { ledger_export(&a[1]); } else if a.first().map(|s| s == "ledgerfuzz").unwrap_or(false) { ledger_fuzz(&a[1..]); } else if a.first().map(|s| s == "ledgerbench").unwrap_or(false) { ledger_bench(&a[1..]); } else if a.first().map(|s| s == "ledgerstream").unwrap_or(false) { ledger_stream(&a[1..]); } else { test_merge(); test_dict(); test_gap_attack(false); test_gap_attack(true); test_pins(); test_transition_fields(); test_quiet_epochs(); test_chain_level_binding(); }
}
