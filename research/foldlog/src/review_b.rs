//! Experiments written by an independent reviewer of the ledger layer (a separately prompted model instance working on a private
//! copy, 2026-12-01), ported to the current interfaces.  They demonstrated its findings against the code as it was then; the
//! experiments marked "must" state what has to hold after the fixes, and `run_checks.sh` records the runs.
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::fri::Params;
use crate::ledger::*;
use crate::merkle::H;
use crate::table;

pub fn run(a: &[String]) {
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let rest = if a.is_empty() { &a[..] } else { &a[1..] };
    match a.first().map(|s| s.as_str()).unwrap_or("") {
        "ef" => ef(),
        "maxblocks" => maxblocks(),
        "amp" => amp(),
        "limbs4" => limbs4(),
        "exhaust" => exhaust(rest),
        "slotvictim" => slotvictim(),
        "unopenable" => unopenable(),
        "audquad" => audquad(),
        "slotspread" => slotspread(),
        "efamp" => efamp(rest),
        "honestcollide" => honestcollide(),
        "groots0" => groots0(),
        "stepfuzz" => stepfuzz(rest),
        "mutfuzz" => mutfuzz(rest),
        "slotfull" => slotfull(),
        "audcost" => audcost(),
        "goals" => goals(rest),
        "grind" => grind(rest[0].parse().unwrap(), rest[1].parse().unwrap(), rest[2].parse().unwrap(), rest[3].parse().unwrap()),
        other => println!("unknown review command {:?}", other),
    }
}
pub fn params() -> Params { Params { rho: 3, a: 2, j0: 3, g: 7, q: 20, b: 4 } }

struct BitW { b: Vec<u8>, n: usize }
impl BitW { fn put(&mut self, v: u64, bits: usize) { for i in 0..bits { if self.n % 8 == 0 { self.b.push(0); } if (v >> i) & 1 == 1 { *self.b.last_mut().unwrap() |= 1 << (self.n % 8); } self.n += 1; } } }
/// Elias-Fano with a caller-chosen number of low bits
pub fn ef_encode_l(tags: &[u64], l: usize) -> Vec<u8> {
    let n = tags.len(); let mut w = BitW { b: Vec::new(), n: 0 }; for t in tags { w.put(*t, l); }
    let mut prev = 0u64; for t in tags { let h = t >> l; for _ in 0..(h - prev) { w.put(0, 1); } w.put(1, 1); prev = h; }
    let mut out = (n as u32).to_le_bytes().to_vec(); out.push(l as u8); out.extend(w.b); out
}

/// 1. Elias-Fano canonicity: how many different byte strings decode to the same tag list?
fn ef() {
    let tb = 40usize;
    let tags: Vec<u64> = { let mut v: Vec<u64> = (0..50u64).map(|i| tag_of(&label_hash(format!("x{}", i).as_bytes()), tb)).collect(); v.sort_unstable(); v };
    let canon = ef_encode(&tags, tb); let mut alt = 0; let mut sizes = Vec::new();
    for l in 0..=tb {
        // small l needs (max tag >> l) unary zero bits: only try those that stay below 16 MB
        if (tags[tags.len() - 1] >> l) > (1 << 27) { continue; }
        let enc = ef_encode_l(&tags, l);
        if enc != canon && ef_decode(&enc, tb).as_deref() == Some(&tags[..]) { alt += 1; sizes.push((l, enc.len())); }
    }
    println!("ef: canonical encoding {} bytes (l={}); {} other byte strings decode to the same list: (l, bytes)={:?}", canon.len(), canon[4], alt, sizes);
    // the empty list
    let empties = (0..=tb).filter(|l| ef_decode(&[0, 0, 0, 0, *l as u8], tb) == Some(Vec::new())).count();
    println!("ef: encodings of the empty list accepted: {}", empties);
    // an auditor accepts all of them and reaches the same digest
    let p = params(); let logb = 5;
    let mut a1 = Auditor::new(p, tb, logb); let mut a2 = Auditor::new(p, tb, logb);
    let roots: Vec<H> = blocks(0, tags.len()).iter().enumerate().map(|(i, _)| [i as u8; 32]).collect();
    if sizes.is_empty() { println!("ef: no second encoding of a tag list exists any more (must be so)"); return; }
    let l2 = sizes.first().map(|x| x.0).unwrap_or(0);
    let d1 = a1.step(&EpochMsg { tags: canon.clone(), roots: roots.clone(), flush: None, cut: 0, kept: Vec::new() });
    let d2 = a2.step(&EpochMsg { tags: ef_encode_l(&tags, l2), roots: roots.clone(), flush: None, cut: 0, kept: Vec::new() });
    println!("ef: two auditors fed different bytes (l={} / l={}) agree on the digest: {}", canon[4], l2, match (d1, d2) { (Some(x), Some(y)) => x.same(&y), _ => false });
}

fn items_pad(tag: &str, n: usize) -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("pad-{}-{}", tag, k).into_bytes(), b"v".to_vec())).collect() }

/// 2. block cap: with a cap of 2^16 sealed blocks an honest label became unreadable after c * 2^16 entries, and a server could do the
///    same to any label with 17 forged seals.  Blocks at or above the cap are now never sealed; the cap is run at 2^16 here.
fn maxblocks() {
    let p = params(); let (tb, logb) = (40usize, 11usize);
    MAX_BLOCKS_LOG.store(16, std::sync::atomic::Ordering::Relaxed);
    // (a) honest writer, block size 1
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); srv.c = 1; let mut aud = Auditor::new(p, tb, logb);
    let lab = b"heavy".to_vec(); let mut ok = true;
    let it: Vec<(Vec<u8>, Vec<u8>)> = (0..65535).map(|k| (lab.clone(), format!("v{}", k).into_bytes())).collect();
    ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false);
    let dg1 = srv.digest(); let t0 = std::time::Instant::now();
    let r1 = srv.try_lookup_range(&lab, false, 0, 1).and_then(|pf| verify_lookup_range(&p, tb, logb, &dg1, &lab, &pf, false, 0, 1).map(|x| (x.0.len(), x.1, pf.probes.len())));
    let t1 = t0.elapsed();
    ok &= aud.step(&srv.append(&[(lab.clone(), b"one-more".to_vec())])).map(|d| d.same(&srv.digest())).unwrap_or(false);
    let dg2 = srv.digest();
    let rd = |all: bool, since: u64, upto: u64| srv.try_lookup_range(&lab, all, since, upto).and_then(|pf| verify_lookup_range(&p, tb, logb, &dg2, &lab, &pf, all, since, upto).map(|x| (x.0.len(), x.1, pf.probes.len())));
    println!("maxblocks honest (c=1, cap 2^16): auditor accepted all={} | 65535 entries: newest (hits, canonical block, probes)={:?} in {:?} | after entry 65536: newest={:?} entries of the last epoch={:?} state at the previous epoch={:?} (all must be readable)", ok, r1, t1, rd(false, 0, 2), rd(true, 2, 2), rd(false, 0, 1));
    // (b) the writer continues past the cap: everything goes into the last block and stays readable
    let more: Vec<(Vec<u8>, Vec<u8>)> = (0..40).map(|k| (lab.clone(), format!("w{}", k).into_bytes())).collect();
    let acc = aud.step(&srv.append(&more)).map(|d| d.same(&srv.digest())).unwrap_or(false); let dg3 = srv.digest();
    let r = srv.try_lookup_range(&lab, true, 3, 3).and_then(|pf| verify_lookup_range(&p, tb, logb, &dg3, &lab, &pf, true, 3, 3).map(|x| (x.0.len(), x.1, pf.probes.len())));
    let rn = srv.try_lookup_range(&lab, false, 0, 3).and_then(|pf| verify_lookup_range(&p, tb, logb, &dg3, &lab, &pf, false, 0, 3).map(|x| (x.0.first().map(|h| h.2 == value_hash(b"w39")), x.1, pf.probes.len())));
    println!("maxblocks beyond the cap: 40 more entries accepted={} | entries of that epoch (count, canonical block, probes)={:?} | newest value is the last one written (ok, canonical block, probes)={:?}", acc, r, rn);
    // (c) dishonest server: 17 forged seals at blocks 2^k - 1
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb); let v = b"victim".to_vec(); let mut ok = true;
    for e in 0..3 { let mut it = items_pad(&format!("b{}", e), 5); it.push((v.clone(), format!("key{}", e).into_bytes())); ok &= aud.step(&srv.append(&it)).is_some(); }
    let before = srv.try_lookup_range(&v, true, 0, 3).and_then(|pf| verify_lookup_range(&p, tb, logb, &srv.digest(), &v, &pf, true, 0, 3)).map(|x| x.0.len());
    for k in 0..=16 { srv.forge.push(Forged::seal(&v, (1usize << k) - 1, b"x")); }
    ok &= aud.step(&srv.append(&items_pad("b3", 5))).map(|d| d.same(&srv.digest())).unwrap_or(false);
    let now = srv.try_lookup_range(&v, true, 0, 4).and_then(|pf| verify_lookup_range(&p, tb, logb, &srv.digest(), &v, &pf, true, 0, 4)).map(|x| (x.0.len(), x.1));
    let old = srv.try_lookup_range(&v, true, 0, 3).and_then(|pf| verify_lookup_range(&p, tb, logb, &srv.digest(), &v, &pf, true, 0, 3)).map(|x| x.0.len());
    println!("maxblocks forged: auditor accepted all={} | history before={:?} | after 17 forged seals: history (entries, canonical block)={:?} (must be readable; the forged seals show up as entries) | state before the forgery, from the new digest={:?}", ok, before, now, old);
    MAX_BLOCKS_LOG.store(32, std::sync::atomic::Ordering::Relaxed);
}

/// 3. work of the reader against the size of the proof: canonical block driven to 65535 with 31 forged seals
fn amp() {
    let p = params(); let (tb, logb) = (40usize, 8usize);
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb); let v = b"victim".to_vec(); let mut ok = true;
    let mut it = items_pad("a", 5); it.push((v.clone(), b"key0".to_vec())); ok &= aud.step(&srv.append(&it)).is_some();
    // seals on the search path of block 65535
    let (plus, _) = path_sets(65535); for s in &plus { srv.forge.push(Forged::seal(&v, *s, b"x")); }
    ok &= aud.step(&srv.append(&items_pad("b", 5))).map(|d| d.same(&srv.digest())).unwrap_or(false);
    let dg = srv.digest();
    for all in [false, true] {
        let t0 = std::time::Instant::now(); let pf = srv.try_lookup_range(&v, all, 0, 2); let tp = t0.elapsed();
        match pf { None => println!("amp all={}: prover failed", all), Some(pf) => {
            let t1 = std::time::Instant::now(); let r = verify_lookup_range(&p, tb, logb, &dg, &v, &pf, all, 0, 2); let tv = t1.elapsed();
            println!("amp all={}: forged seals={} auditor ok={} | proof probes={} bytes={} | prover {:?} verifier {:?} | answer={:?}", all, plus.len(), ok, pf.probes.len(), pf.bytes(), tp, tv, r.map(|x| (x.0.len(), x.1)));
        } }
    }
}

/// grind labels whose block / seal tags collide among blocks 0..nb (tb bits); prints them
pub fn grind(tb: usize, nb: usize, want: usize, threads: usize) {
    use std::sync::{atomic::{AtomicUsize, Ordering}, Arc, Mutex};
    let found = Arc::new(AtomicUsize::new(0)); let out = Arc::new(Mutex::new(Vec::new())); let mut hs = Vec::new();
    for t in 0..threads {
        let (found, out) = (found.clone(), out.clone());
        hs.push(std::thread::spawn(move || {
            let mut i = t as u64;
            while found.load(Ordering::Relaxed) < want {
                let lab = format!("g-{}", i); let lh = label_hash(lab.as_bytes()); i += threads as u64;
                let mut tags: Vec<(u64, usize)> = (0..nb).map(|b| (block_tag(&lh, b, tb) & !(1u64 << (tb - 1)), b)).collect(); tags.sort_unstable();
                // equal after clearing the top bit  <=>  tau_b == tau_b' or tau_b == sigma_b'
                for w in tags.windows(2) { if w[0].0 == w[1].0 {
                    let (b1, b2) = (w[0].1.min(w[1].1), w[0].1.max(w[1].1)); let same = block_tag(&lh, b1, tb) == block_tag(&lh, b2, tb);
                    out.lock().unwrap().push((lab.clone(), b1, b2, same)); found.fetch_add(1, Ordering::Relaxed);
                    println!("GRIND {} {} {} {}", lab, b1, b2, if same { "tau=tau" } else { "tau=sigma" });
                } }
            }
        }));
    }
    for h in hs { h.join().unwrap(); }
}

// ---------------------------------------------------------------------------------------------------------------------------
// 4. goal-direct fuzz: a server that publishes arbitrary (tag, leaf) rows; the goals L1-L3 and L6 are checked on the reader's
//    accepted answers themselves (prefix property between digests, answers about earlier epochs, newest = first of history,
//    ranges), and only additionally against the author's reference.
pub struct Rng(pub u64);
impl Rng { pub fn next(&mut self) -> usize { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; (self.0 >> 11) as usize } pub fn below(&mut self, n: usize) -> usize { self.next() % n } }
type Ans = Option<(Vec<Hit>, usize)>;
fn ask(srv: &Ledger, p: &Params, tb: usize, logb: usize, dg: &LDigest, lab: &[u8], all: bool, since: u64, upto: u64) -> (Option<LProof>, Ans) {
    let pf = srv.try_lookup_range(lab, all, since, upto); let r = pf.as_ref().and_then(|pf| verify_lookup_range(p, tb, logb, dg, lab, pf, all, since, upto)); (pf, r)
}
pub fn goals(a: &[String]) {
    let seeds: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(8); let epochs: u64 = a.get(1).map(|s| s.parse().unwrap()).unwrap_or(40);
    let seed0: usize = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(0); let collide: Option<(String, usize, usize)> = a.get(3).map(|s| { let v: Vec<&str> = s.split(',').collect(); (v[0].to_string(), v[1].parse().unwrap(), v[2].parse().unwrap()) });
    let p = params(); let nblocks = 256usize;
    let mut st = std::collections::BTreeMap::<&'static str, usize>::new(); let mut first_bad: Vec<String> = Vec::new();
    macro_rules! bump { ($k:expr) => { *st.entry($k).or_insert(0) += 1; }; }
    macro_rules! bad { ($k:expr, $($arg:tt)*) => { *st.entry($k).or_insert(0) += 1; if first_bad.len() < 12 { first_bad.push(format!("{}: {}", $k, format!($($arg)*))); } }; }
    for seed in seed0..seed0 + seeds {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15u64 ^ ((seed as u64 + 1) * 0xD1B5_4A32_D192_ED03));
        let tb = if collide.is_some() { 33 } else { [40usize, 33, 44][seed % 3] }; let logb = 3 + seed % 3; let noflush = seed % 2 == 0; let m = if noflush { usize::MAX } else { 70 + 20 * (seed % 4) };
        let mut srv = Ledger::new(p, tb, m, logb); srv.c = 1 + (seed / 2) % 3; let mut aud = Auditor::new(p, tb, logb);
        let mut victims: Vec<Vec<u8>> = (0..3).map(|i| format!("victim-{}-{}", seed, i).into_bytes()).collect();
        if let Some((l, _, _)) = &collide { victims[0] = l.clone().into_bytes(); }
        let honest: Vec<Vec<u8>> = (0..2).map(|i| format!("honest-{}-{}", seed, i).into_bytes()).collect();
        let vlh: Vec<H> = victims.iter().map(|v| label_hash(v)).collect();
        let mut truth: Vec<Vec<(u64, H)>> = vec![Vec::new(); honest.len()];
        let mut tags: Vec<(u64, u64)> = Vec::new();
        let mut hist: Vec<Vec<(Vec<Hit>, usize)>> = vec![vec![(Vec::new(), 0)]; victims.len()];      // hist[v][e] = full answer at digest e
        let mut per_addr: std::collections::HashMap<u32, usize> = Default::default();
        for ep in 1..=epochs {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..4).map(|k| (format!("pad-{}-{}-{}", seed, ep, k).into_bytes(), b"v".to_vec())).collect();
            for (hi, h) in honest.iter().enumerate() { let k = [0, 0, 1, 1, 2, 3, 7][rng.below(7)]; for i in 0..k { let v = format!("h-{}-{}-{}", hi, ep, i).into_bytes(); truth[hi].push((ep, value_hash(&v))); items.push((h.clone(), v)); } }
            // the owner of a victim label writes honestly now and then (through the server's block counter)
            for v in &victims { if rng.below(3) == 0 { for i in 0..1 + rng.below(3) { items.push((v.clone(), format!("own-{}-{}", ep, i).into_bytes())); } } }
            let nraw = [0, 2, 4, 6, 12][rng.below(5)];
            for _ in 0..nraw {
                let vi = rng.below(victims.len()); let lh = vlh[vi];
                let b = match rng.below(10) { 0..=6 => rng.below(8), 7 | 8 => [0, 1, 3, 7, 15][rng.below(5)], _ => 8 + rng.below(12) };
                let b = if let (Some((_, b1, b2)), 0) = (&collide, vi) { if rng.below(2) == 0 { [*b1, *b2][rng.below(2)] } else { b } } else { b };
                let b2 = rng.below(10); let other = vlh[(vi + 1) % victims.len()];
                let (tag, is_seal_tag) = match rng.below(20) { 0..=7 => (block_tag(&lh, b, tb), false), 8..=13 => (seal_tag(&lh, b, tb), true),
                    14 => (block_tag(&lh, b, tb) ^ (1u64 << (if tb > 33 { 32 + rng.below(tb - 33) } else { 31 })), false), 15 => (block_tag(&lh, b2, tb), false), 16 => (seal_tag(&lh, b2, tb), true),
                    17 => (block_tag(&other, b, tb), false), 18 => (block_tag(&lh, b, tb) ^ 1, false), _ => (seal_tag(&lh, b, tb) ^ 2, true) };
                let role = match rng.below(20) { 0..=10 => 2 * b as u64 + is_seal_tag as u64, 11..=13 => 2 * b as u64 + !is_seal_tag as u64, 14 | 15 => (2 * b2 + rng.below(2)) as u64, _ => 2 * b as u64 + is_seal_tag as u64 };
                let epoch = match rng.below(40) { 0 => Some(ep.saturating_sub(1)), 1 => Some(ep + 1), 2 => Some(0), _ => None };
                let lpos = if rng.below(30) == 0 { Some(rng.below(srv.mmr.size() + 8) as u64) } else { None };
                let leaf_lh = if rng.below(25) == 0 { other } else { lh };
                if !noflush { let c = per_addr.entry(tag as u32).or_insert(0); if *c >= 8 { continue; } *c += 1; }
                bump!("raw rows");
                srv.raw.push(Row { tag, lh: leaf_lh, vh: value_hash(format!("raw-{}-{}", ep, rng.below(100000)).as_bytes()), role, epoch, lpos });
            }
            let msg = srv.append(&items);
            match aud.step(&msg) { Some(d) if d.same(&srv.digest()) => { bump!("epochs ok"); } _ => { bad!("AUDITOR MISMATCH", "seed {} ep {}", seed, ep); } }
            if msg.flush.is_some() { bump!("flushes"); }
            for t in ef_decode(&msg.tags, tb).unwrap() { tags.push((t, ep)); }
            let dg = aud.digest();
            for (hi, h) in honest.iter().enumerate() {
                let want: Vec<(u64, H)> = truth[hi].iter().rev().cloned().collect();
                let (_, ra) = ask(&srv, &p, tb, logb, &dg, h, true, 0, ep); let (_, rn) = ask(&srv, &p, tb, logb, &dg, h, false, 0, ep);
                bump!("honest reads");
                if ra.as_ref().map(|x| x.0.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>()) != Some(want.clone()) { bad!("L6 HONEST HISTORY", "seed {} ep {} label {} c {}", seed, ep, hi, srv.c); }
                if rn.as_ref().map(|x| x.0.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>()) != Some(want.iter().take(1).cloned().collect()) { bad!("L6 HONEST NEWEST", "seed {} ep {} label {}", seed, ep, hi); }
            }
            for (vi, v) in victims.iter().enumerate() {
                let (pa, ra) = ask(&srv, &p, tb, logb, &dg, v, true, 0, ep); let (pn, rn) = ask(&srv, &p, tb, logb, &dg, v, false, 0, ep);
                let (ha, beta) = match ra { Some(x) => x, None => { bad!("NO ANSWER", "seed {} ep {} victim {} prover={}", seed, ep, vi, pa.is_some()); hist[vi].push((Vec::new(), 0)); continue; } };
                bump!("victim reads"); *st.entry("visible entries (sum)").or_insert(0) += ha.len(); let mb = st.entry("max canonical block").or_insert(0); *mb = (*mb).max(beta);
                // L3
                if rn != Some((ha.iter().take(1).cloned().collect(), beta)) { bad!("L3 NEWEST != FIRST", "seed {} ep {} victim {}", seed, ep, vi); }
                // L2: the previous digest's sequence is the part with epoch < ep, and the rest is stamped ep
                let prev = &hist[vi][ep as usize - 1].0; let k = ha.len() - prev.len().min(ha.len());
                if ha.len() < prev.len() || &ha[k..] != &prev[..] || ha[..k].iter().any(|x| x.1 != ep) { bad!("L2 PREFIX", "seed {} ep {} victim {} prev {} now {}", seed, ep, vi, prev.len(), ha.len()); }
                if ha.windows(2).any(|w| w[0].1 < w[1].1) { bad!("L2 EPOCH ORDER", "seed {} ep {} victim {}", seed, ep, vi); }
                // reference
                let (oh, ob) = crate::ledger_oracle(&tags, &srv.leaves, &vlh[vi], tb, ep, nblocks);
                if oh != ha || ob != beta { bad!("ORACLE", "seed {} ep {} victim {} oracle {} reader {}", seed, ep, vi, oh.len(), ha.len()); }
                hist[vi].push((ha.clone(), beta));
                for _ in 0..3 {
                    let t = 1 + rng.below(ep as usize) as u64; let s = 1 + rng.below(t as usize + 1) as u64; let (then, bt) = hist[vi][t as usize].clone();
                    let (_, r1) = ask(&srv, &p, tb, logb, &dg, v, true, 0, t); let (_, r2) = ask(&srv, &p, tb, logb, &dg, v, false, 0, t);
                    bump!("earlier-epoch reads");
                    if r1 != Some((then.clone(), bt)) { bad!("L2 UPTO HISTORY", "seed {} ep {} victim {} upto {}", seed, ep, vi, t); }
                    if r2 != Some((then.iter().take(1).cloned().collect(), bt)) { bad!("L2 UPTO NEWEST", "seed {} ep {} victim {} upto {}", seed, ep, vi, t); }
                    let want: Vec<Hit> = then.iter().filter(|x| x.1 >= s).cloned().collect();
                    let (_, r3) = ask(&srv, &p, tb, logb, &dg, v, true, s, t); let (_, r4) = ask(&srv, &p, tb, logb, &dg, v, false, s, t);
                    if r3 != Some((want.clone(), bt)) { bad!("RANGE HISTORY", "seed {} ep {} victim {} [{}, {}]", seed, ep, vi, s, t); }
                    if r4 != Some((want.iter().take(1).cloned().collect(), bt)) { bad!("RANGE NEWEST", "seed {} ep {} victim {} [{}, {}]", seed, ep, vi, s, t); }
                }
                // L1: other proofs for the same question.  Any accepted one must give the same answer.
                let (pa, pn) = (pa.unwrap(), pn.unwrap()); let t = 1 + rng.below(ep as usize) as u64; let s = 1 + rng.below(t as usize + 1) as u64;
                let others: Vec<LProof> = [(true, 0, t), (false, 0, t), (true, s, ep), (false, s, ep), (true, s, t)].iter().filter_map(|(al, si, up)| srv.try_lookup_range(v, *al, *si, *up)).collect();
                for (all, base, want) in [(true, &pa, (ha.clone(), beta)), (false, &pn, (ha.iter().take(1).cloned().collect::<Vec<_>>(), beta))] {
                    let mut muts: Vec<LProof> = others.clone(); muts.push(if all { pn.clone() } else { pa.clone() });
                    let np = base.probes.len();
                    for _ in 0..6 {
                        let mut x = base.clone(); let i = rng.below(np);
                        match rng.below(12) {
                            0 => { x.probes.truncate(i); }
                            1 => { let pr = x.probes[i].clone(); x.probes.insert(i, pr); }
                            2 => { let j = rng.below(np); x.probes.swap(i, j); }
                            3 => { let pr = &mut x.probes[i]; if pr.entries.len() > 1 { let j = rng.below(pr.entries.len() - 1); pr.entries.swap(j, j + 1); } }
                            4 => { let pr = &mut x.probes[i]; if !pr.entries.is_empty() { let o = pr.entries[0].clone(); pr.entries.push(o); } }
                            5 => { let pr = &mut x.probes[i]; if !pr.seals.is_empty() { let o = pr.seals.remove(0); pr.entries.insert(0, o); } }
                            6 => { let pr = &mut x.probes[i]; if !pr.entries.is_empty() { let o = pr.entries.remove(0); pr.seals.push(o); } }
                            7 => { let pr = &mut x.probes[i]; if !pr.seals.is_empty() { pr.seals.remove(0); } }
                            8 => { let pr = &mut x.probes[i]; if !pr.entries.is_empty() { let j = rng.below(pr.entries.len()); pr.entries.remove(j); } }
                            9 => { let j = rng.below(np); let (e2, s2) = (x.probes[j].entries.clone(), x.probes[j].seals.clone()); x.probes[i].entries = e2; x.probes[i].seals = s2; }
                            10 => { let j = rng.below(others.len().max(1)); if let Some(o) = others.get(j) { if let Some(pr) = o.probes.get(i) { x.probes[i] = pr.clone(); } } }
                            _ => { let pr = &mut x.probes[i]; if !pr.bucket.is_empty() { let j = rng.below(pr.bucket.len()); pr.bucket[j].2 ^= 1; } }
                        }
                        muts.push(x);
                    }
                    for x in &muts { bump!("alternative proofs tried"); if let Some(r) = verify_lookup_range(&p, tb, logb, &dg, v, x, all, 0, ep) { bump!("alternative proofs accepted"); if r != want { bad!("L1 SECOND ANSWER", "seed {} ep {} victim {} all {}", seed, ep, vi, all); } } }
                }
            }
        }
    }
    println!("goals: seeds {}..{} epochs {} collide={:?}", seed0, seed0 + seeds, epochs, collide);
    for (k, v) in &st { println!("  {:32} {}", k, v); }
    for s in &first_bad { println!("  FIRST BAD: {}", s); }
}

/// cost of one more tag when the pending table is at its cap
fn audcost() {
    let p = params(); let tb = 40usize;
    for skew in [false, true] {
        let mut line = Vec::new();
        for logb in [10usize, 13, 16] {
            let mut aud = Auditor::new(p, tb, logb); let mut next_tag = 0u64; let mut rng = Rng(77); let n = max_pending(logb) - 1;
            let mut mk = |aud: &Auditor, n: usize, next_tag: &mut u64, rng: &mut Rng| -> EpochMsg {
                let mut tags: Vec<u64> = (0..n).map(|_| if skew { *next_tag += 1; (*next_tag << logb) & ((1u64 << tb) - 1) } else { (rng.next() as u64) & ((1u64 << tb) - 1) }).collect(); tags.sort_unstable();
                EpochMsg { tags: ef_encode(&tags, tb), roots: blocks(aud.size, n).iter().map(|_| [7u8; 32]).collect(), flush: None, cut: 0, kept: Vec::new() } };
            let m = mk(&aud, n, &mut next_tag, &mut rng); let t0 = std::time::Instant::now(); assert!(aud.step(&m).is_some()); let big = t0.elapsed();
            let m1 = mk(&aud, 1, &mut next_tag, &mut rng); let h0 = aud.hashes; let t1 = std::time::Instant::now(); assert!(aud.step(&m1).is_some()); let one = t1.elapsed();
            line.push(format!("cap {:>8}: batch of {} tags {:.2?}; one more tag {:.2?} ({} hash calls); state {} MB", max_pending(logb), n, big, one, aud.hashes - h0, aud.list.len() * 48 / 1_000_000));
        }
        println!("audcost {}:", if skew { "all tags in one pending bucket (server-chosen low bits)" } else { "uniform tags" });
        for l in line { println!("   {}", l); }
    }
}

/// 6. Client-side grinding of the slot class (labels whose tags agree modulo the slot count of the largest level): an honest server
///    cannot flush more than b * g cells of one class, and it may not leave any pending tag out.
fn slotfull() {
    let p = params(); let (tb, logb) = (40usize, 5usize); let jtop = p.j(p.g - 1); let mask = (1u64 << jtop) - 1;
    let mut labs: Vec<Vec<u8>> = Vec::new(); let mut i = 0u64; let mut hashes = 0u64; let want = p.b * p.g + 1;
    while labs.len() < want { let l = format!("evil-{}", i).into_bytes(); i += 1; hashes += 1; if tag_of(&label_hash(&l), tb) & mask == 0x1234 & mask { labs.push(l); } }
    println!("slotfull: level slots are addressed by the low {} tag bits; ground {} labels with equal low bits using {} hashes (b*g = {} cells per class)", jtop, labs.len(), hashes, p.b * p.g);
    let mut srv = Ledger::new(p, tb, 60, logb); let mut aud = Auditor::new(p, tb, logb); let mut n = 0;
    // some ordinary traffic and one flush first
    for e in 0..3 { let msg = srv.append(&items_pad(&format!("s{}", e), 25)); assert!(aud.step(&msg).is_some()); }
    println!("slotfull: honest traffic: epochs={} flushes so far={} pending={}", srv.epoch, srv.has_index as usize, srv.list.len());
    let it: Vec<(Vec<u8>, Vec<u8>)> = labs.iter().map(|l| (l.clone(), b"key".to_vec())).collect();
    let mut it2 = it.clone(); it2.extend(items_pad("fill", 40));
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let msg = srv.append(&it2); (msg.flush.is_some(), aud.step(&msg).is_some()) }));
    match r { Ok((f, a)) => println!("slotfull: honest server appended {} ground labels: flush={} auditor accepted={}", labs.len(), f, a), Err(e) => println!("slotfull: honest server PANICKED while flushing {} ground single-entry labels: {:?}", labs.len(), e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned())) }
}

// ---------------------------------------------------------------------------------------------------------------------------
// 7. structural mutations of lookup proofs: panics of the Rust verifier, second answers, and disagreement with verify_ledger.py
use crate::gf::{self, E};
fn flip(h: &mut H, rng: &mut Rng) { let i = rng.below(32); h[i] ^= 1 << rng.below(8); }
fn mut_hashes(v: &mut Vec<H>, rng: &mut Rng) { match rng.below(4) { 0 => { v.pop(); } 1 => { v.push([0u8; 32]); } 2 => { if !v.is_empty() { let i = rng.below(v.len()); flip(&mut v[i], rng); } } _ => { if v.len() > 1 { let i = rng.below(v.len() - 1); v.swap(i, i + 1); } } } }
fn mut_opening(o: &mut Opening, rng: &mut Rng) {
    match rng.below(12) { 0 => o.pos = o.pos.wrapping_add(1), 1 => o.pos = o.pos.wrapping_sub(1), 2 => o.epoch = o.epoch.wrapping_add(1), 3 => o.epoch = o.epoch.wrapping_sub(1), 4 => o.lpos = o.lpos.wrapping_add(1),
        5 => o.role ^= 1, 6 => o.role = o.role.wrapping_add(2), 7 => flip(&mut o.lh, rng), 8 => flip(&mut o.vh, rng), 9 => o.pos = u64::MAX, 10 => o.role = u64::MAX, _ => mut_hashes(&mut o.path, rng) }
}
fn mut_openings(v: &mut Vec<Opening>, rng: &mut Rng) {
    if v.is_empty() { return; } let j = rng.below(v.len());
    match rng.below(5) { 0 => { v.remove(j); } 1 => { let o = v[j].clone(); v.insert(j, o); } 2 => { let k = rng.below(v.len()); v.swap(j, k); } _ => mut_opening(&mut v[j], rng) }
}
fn mut_u64s(v: &mut Vec<u64>, rng: &mut Rng) {
    match rng.below(6) { 0 => { v.pop(); } 1 => { v.push(0); } 2 => { v.clear(); }
        3 => { if !v.is_empty() { let i = rng.below(v.len()); if v[i] < u64::MAX - gf::P { v[i] += gf::P; } else { v[i] = u64::MAX; } } }          // the second encoding of a small element
        _ => { if !v.is_empty() { let i = rng.below(v.len()); v[i] = gf::add(v[i], 1 + rng.below(3) as u64); } } }
}
fn mut_path(x: &mut crate::dict::Path, rng: &mut Rng) {
    match rng.below(10) {
        0 => { x.ops.pop(); } 1 => { if let Some(o) = x.ops.first().cloned() { x.ops.push(o); } } 2 => { x.rows.pop(); } 3 => { x.rows.push(None); }
        4 => { if !x.rows.is_empty() { let i = rng.below(x.rows.len()); x.rows[i] = None; } }
        5 | 6 => { let n = x.rows.len(); if n > 0 { let i = rng.below(n); if let Some((row, pth)) = x.rows[i].as_mut() { if rng.below(3) == 0 { mut_hashes(pth, rng); } else { mut_u64s(row, rng); } } else { x.rows[i] = Some((vec![0; 8], vec![[0u8; 32]; 3])); } } }
        _ => { let n = x.ops.len(); if n > 0 { let i = rng.below(n); let (coset, pth) = &mut x.ops[i];
            match rng.below(5) { 0 => { coset.pop(); } 1 => { coset.push(E::ZERO); } 2 => mut_hashes(pth, rng), 3 => { if !coset.is_empty() { let j = rng.below(coset.len()); coset[j].0[0] = u64::MAX; } } _ => { if !coset.is_empty() { let j = rng.below(coset.len()); coset[j].0[rng.below(gf::DEG)] ^= 1; } } } } }
    }
}
pub fn mutate(x: &mut LProof, rng: &mut Rng, others: &[LProof]) {
    if x.probes.is_empty() { if let Some(o) = others.first() { if let Some(pr) = o.probes.first() { x.probes.push(pr.clone()); } } return; }
    let np = x.probes.len(); let i = rng.below(np);
    match rng.below(24) {
        0 => { x.probes.remove(i); } 1 => { let pr = x.probes[i].clone(); x.probes.insert(i, pr); } 2 => { let j = rng.below(np); x.probes.swap(i, j); } 3 => { x.probes.truncate(i); }
        4 => { if let Some(o) = others.get(rng.below(others.len().max(1))) { if !o.probes.is_empty() { let pr = o.probes[rng.below(o.probes.len())].clone(); if rng.below(2) == 0 { x.probes.push(pr); } else { x.probes[i] = pr; } } } }
        5 => { x.probes[i].index = None; }
        6 => { let j = rng.below(np); let ix = x.probes[j].index.clone(); x.probes[i].index = ix; }
        7 | 8 => { let b = &mut x.probes[i].bucket; if b.is_empty() { b.push((1, 2, 3)); } else { let j = rng.below(b.len());
            match rng.below(7) { 0 => { b.remove(j); } 1 => { let t = b[j]; b.push(t); } 2 => b[j].0 ^= 1 << rng.below(40), 3 => b[j].1 = b[j].1.wrapping_add(1), 4 => b[j].2 = b[j].2.wrapping_sub(1), 5 => b[j].1 = u64::MAX, _ => { let k = rng.below(b.len()); b.swap(j, k); } } } }
        9 => mut_hashes(&mut x.probes[i].bpath, rng),
        10 | 11 | 12 => mut_openings(&mut x.probes[i].seals, rng),
        13 | 14 | 15 => mut_openings(&mut x.probes[i].entries, rng),
        16 => { let pr = &mut x.probes[i]; if !pr.seals.is_empty() { let o = pr.seals.remove(0); pr.entries.insert(0, o); } }
        17 => { let pr = &mut x.probes[i]; if !pr.entries.is_empty() { let o = pr.entries.remove(0); pr.seals.push(o); } }
        18 => { let j = rng.below(np); let (e2, s2) = (x.probes[j].entries.clone(), x.probes[j].seals.clone()); x.probes[i].entries = e2; x.probes[i].seals = s2; }
        _ => { if let Some(ix) = x.probes[i].index.as_mut() { mut_path(ix, rng); } else { let b = &mut x.probes[i].bucket; if !b.is_empty() { let j = rng.below(b.len()); b[j].2 ^= 1; } } }
    }
}
fn jopen(o: &Opening) -> String { format!("{{\"pos\":{},\"lh\":\"{}\",\"vh\":\"{}\",\"epoch\":{},\"lpos\":{},\"role\":{},\"path\":[{}]}}", o.pos, crate::hx(&o.lh), crate::hx(&o.vh), o.epoch, o.lpos, o.role, o.path.iter().map(|h| format!("\"{}\"", crate::hx(h))).collect::<Vec<_>>().join(",")) }
pub fn jproof(pf: &LProof) -> String { format!("[{}]", pf.probes.iter().map(|pr| format!("{{\"index\":{},\"bucket\":[{}],\"bpath\":[{}],\"seals\":[{}],\"entries\":[{}]}}",
    pr.index.as_ref().map(|x| crate::jpath(x)).unwrap_or("null".into()), pr.bucket.iter().map(|t| format!("[{},{},{}]", t.0, t.1, t.2)).collect::<Vec<_>>().join(","),
    pr.bpath.iter().map(|h| format!("\"{}\"", crate::hx(h))).collect::<Vec<_>>().join(","), pr.seals.iter().map(jopen).collect::<Vec<_>>().join(","), pr.entries.iter().map(jopen).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(",")) }
fn jdg(d: &LDigest) -> String { format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size, d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, crate::hx(h))).collect::<Vec<_>>().join(","), crate::hx(&d.pend_root), crate::hx(&d.ph), d.index.as_ref().map(|x| crate::jdigest(x)).unwrap_or("null".into())) }

/// usage: review mutfuzz ROUNDS [EXPORT_FILE EXPORT_EVERY]
/// A dishonest server (forged seals / entries, flushes); every accepted mutated proof must give the reference answer for the question
/// it is presented for; panics are caught and reported; a sample of the cases is written for verify_ledger.py.
pub fn mutfuzz(a: &[String]) {
    let rounds: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(2000); let file = a.get(1).cloned(); let every: usize = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let g = |i: usize, d: usize| a.get(i).map(|s| s.parse().unwrap()).unwrap_or(d);
    let p = params(); let (tb, m, logb) = (g(3, 40), 90usize, g(4, 4)); let nblocks = 256usize;
    let mut srv = Ledger::new(p, tb, m, logb); srv.c = g(5, 2); let mut aud = Auditor::new(p, tb, logb); let mut rng = Rng(0xDEAD_BEEF_1234_5678 ^ (g(6, 0) as u64 * 0x9E37_79B9));
    let labels: Vec<Vec<u8>> = ["heavy", "forged", "multi", "rare", "absent"].iter().map(|s| s.as_bytes().to_vec()).collect();
    let mut tags: Vec<(u64, u64)> = Vec::new(); let mut cases: Vec<String> = Vec::new(); let mut per_addr: std::collections::HashMap<u32, usize> = Default::default();
    let (mut tried, mut acc, mut second, mut panics, mut n_case) = (0usize, 0usize, 0usize, 0usize, 0usize); let mut first: Vec<String> = Vec::new();
    std::panic::set_hook(Box::new(|_| {}));
    let epochs = 40u64;
    for ep in 1..=epochs {
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..6).map(|k| (format!("pad-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        items.push((labels[0].clone(), format!("h-{}", ep).into_bytes()));
        for i in 0..rng.below(4) { items.push((labels[2].clone(), format!("m-{}-{}", ep, i).into_bytes())); }
        if ep % 7 == 2 { items.push((labels[3].clone(), format!("r-{}", ep).into_bytes())); }
        if ep % 3 == 0 { items.push((labels[1].clone(), format!("f-{}", ep).into_bytes())); }
        for _ in 0..rng.below(4) { let b = rng.below(7); let lh = label_hash(&labels[1]); let st = rng.below(2) == 0; let tag = if st { seal_tag(&lh, b, tb) } else { block_tag(&lh, b, tb) };
            let c = per_addr.entry(tag as u32).or_insert(0); if *c >= 6 { continue; } *c += 1;
            srv.raw.push(Row { tag, lh, vh: value_hash(format!("x-{}-{}", ep, rng.below(1000)).as_bytes()), role: if rng.below(4) == 0 { rng.below(14) as u64 } else { 2 * b as u64 + st as u64 },
                epoch: if g(7, 0) == 1 && rng.below(10) == 0 { Some(if rng.below(2) == 0 { ep - 1 } else { ep + 1 }) } else { None }, lpos: if g(7, 0) == 1 && rng.below(10) == 0 { Some(rng.below(srv.mmr.size() + 4) as u64) } else { None } });
            if g(7, 0) == 1 && rng.below(6) == 0 { let n = srv.raw.len(); srv.raw[n - 1].lh = label_hash(&labels[2]); } }
        let msg = srv.append(&items); assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
        for t in ef_decode(&msg.tags, tb).unwrap() { tags.push((t, ep)); }
        if ep < 6 || (ep % 4 != 0 && ep != epochs) { continue; }
        let dg = aud.digest();
        for _ in 0..rounds / 9 {
            let li = rng.below(labels.len()); let lab = &labels[li]; let lh = label_hash(lab);
            let upto = if rng.below(2) == 0 { ep } else { 1 + rng.below(ep as usize) as u64 }; let since = if rng.below(2) == 0 { 0 } else { rng.below(upto as usize + 2) as u64 }; let all = rng.below(2) == 0;
            let base = srv.try_lookup_range(lab, all, since, upto).unwrap();
            let others: Vec<LProof> = vec![srv.try_lookup_range(lab, !all, since, upto).unwrap(), srv.try_lookup_range(&labels[(li + 1) % labels.len()], all, since, upto).unwrap(), srv.try_lookup_range(lab, all, 0, ep).unwrap()];
            let mut x = base.clone(); for _ in 0..1 + rng.below(2) { mutate(&mut x, &mut rng, &others); }
            // the question may differ from the one the proof was made for
            let (qa, qs, qu) = match rng.below(8) { 0 => (!all, since, upto), 1 => (all, since.saturating_sub(1), upto), 2 => (all, since, (upto + 1).min(ep + 1)), 3 => (all, since + 1, upto), _ => (all, since, upto) };
            let (oh, ob) = crate::ledger_oracle(&tags, &srv.leaves, &lh, tb, qu.min(ep), nblocks);
            let want: Vec<Hit> = oh.iter().filter(|h| h.1 >= qs).take(if qa { usize::MAX } else { 1 }).cloned().collect();
            tried += 1;
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify_lookup_range(&p, tb, logb, &dg, lab, &x, qa, qs, qu)));
            let r = match r { Err(_) => { panics += 1; if first.len() < 8 { first.push(format!("PANIC label {} all {} since {} upto {}", li, qa, qs, qu)); } continue; } Ok(r) => r };
            if let Some(ans) = &r { acc += 1; if qu > ep || ans != &(want.clone(), ob) { second += 1; if first.len() < 8 { first.push(format!("SECOND ANSWER label {} all {} since {} upto {} ep {}", li, qa, qs, qu, ep)); } } }
            if file.is_some() && (tried % every == 0 || r.is_some() && tried % 3 == 0) {
                n_case += 1;
                let rj = r.map(|(h, beta)| format!("{{\"hits\":[{}],\"beta\":{}}}", h.iter().map(|y| format!("[{},{},\"{}\"]", y.0, y.1, crate::hx(&y.2))).collect::<Vec<_>>().join(","), beta)).unwrap_or("null".into());
                cases.push(format!("{{\"digest\":{},\"label\":\"{}\",\"all\":{},\"since\":{},\"upto\":{},\"what\":\"mut{}\",\"proof\":{},\"rust\":{}}}", jdg(&dg), String::from_utf8_lossy(lab), qa, qs, qu, tried, jproof(&x), rj));
            }
        }
    }
    let _ = std::panic::take_hook();
    println!("mutfuzz: mutated proofs tried={} accepted={} (all with the reference answer: {}) wrong or second answers={} panics={} | exported cases={}", tried, acc, second == 0, second, panics, n_case);
    for s in &first { println!("   {}", s); }
    if let Some(f) = file {
        let out = format!("{{\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"q\":{},\"deg\":{},\"tb\":{},\"logb\":{},\"max_blocks_log\":{},\"cases\":[\n{}\n]}}\n", p.rho, p.a, p.j0, p.g, p.b, p.q, gf::DEG, tb, logb, MAX_BLOCKS_LOG.load(std::sync::atomic::Ordering::Relaxed), cases.join(",\n"));
        std::fs::write(&f, out).expect("write"); println!("mutfuzz: wrote {}", f);
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// 8. structural mutations of epoch messages (tags, block roots, flush transition and new index digest): panics and acceptances
fn mut_es(v: &mut Vec<E>, rng: &mut Rng) { match rng.below(5) { 0 => { v.pop(); } 1 => { v.push(E::ZERO); } 2 => { v.clear(); } 3 => { if !v.is_empty() { let i = rng.below(v.len()); v[i].0[0] = u64::MAX; } } _ => { if !v.is_empty() { let i = rng.below(v.len()); v[i].0[rng.below(gf::DEG)] ^= 1; } } } }
fn mut_msg(m: &mut EpochMsg, rng: &mut Rng, g: usize) -> &'static str {
    let has_flush = m.flush.is_some();
    match rng.below(if has_flush { 40 } else { 8 }) {
        0 => { if !m.tags.is_empty() { let i = rng.below(m.tags.len()); m.tags[i] ^= 1 << rng.below(8); } "tags bit" }
        1 => { let k = rng.below(4); for (i, b) in ((rng.next() as u32).to_le_bytes()).iter().enumerate() { if i <= k { m.tags[i] = *b; } } "tags count" }
        2 => { m.tags[4] = rng.below(70) as u8; "tags l" }
        3 => { let n = rng.below(m.tags.len() + 1); m.tags.truncate(n); "tags truncated" }
        4 => { for _ in 0..1 + rng.below(9) { m.tags.push(rng.next() as u8); } "tags extended" }
        5 => { m.roots.pop(); "root removed" } 6 => { m.roots.push([1u8; 32]); "root added" }
        7 => { m.tags = (0..rng.below(64)).map(|_| rng.next() as u8).collect(); "tags garbage" }
        k => { let (t, d) = m.flush.as_mut().unwrap();
            match k {
                8 => { d.epoch = d.epoch.wrapping_add(1); "nd.epoch+1" } 9 => { d.epoch = d.epoch.wrapping_sub(1); "nd.epoch-1" }
                10 => { d.roots.pop(); "nd.roots pop" } 11 => { d.roots.push(None); "nd.roots push" } 12 => { let i = rng.below(d.roots.len()); d.roots[i] = match d.roots[i] { None => Some([3u8; 32]), Some(_) => None }; "nd.roots toggle" }
                13 => { d.pins.pop(); "nd.pins pop" } 14 => { d.pins.push(None); "nd.pins push" } 15 => { let i = rng.below(d.pins.len()); d.pins[i] = match d.pins[i] { None => Some(E::ZERO), Some(_) => None }; "nd.pins toggle" }
                16 => { mut_hashes(&mut d.groots, rng); "nd.groots" } 17 => { d.groots.clear(); "nd.groots clear" } 18 => { mut_es(&mut d.fin, rng); "nd.fin" }
                19 => { t.target = rng.below(g + 3); "target" } 20 => { t.batch_logn = rng.below(40); "batch_logn" }
                21 => { t.audit.start = rng.below(g + 3); "audit.start" } 22 => { t.audit.full = !t.audit.full; "audit.full" }
                23 => { t.audit.paths.pop(); "audit.paths pop" } 24 => { if let Some(x) = t.audit.paths.first().cloned() { t.audit.paths.push(x); } "audit.paths push" }
                25 | 26 => { let n = t.audit.paths.len(); if n > 0 { let i = rng.below(n); mut_path(&mut t.audit.paths[i], rng); } "audit path" }
                27 => { t.merge.tabs.pop(); "merge.tabs pop" }
                28 => { let n = t.merge.tabs.len(); if n > 0 { let i = rng.below(n); let tp = &mut t.merge.tabs[i]; match rng.below(6) { 0 => mut_es(&mut tp.ev_main, rng), 1 => mut_es(&mut tp.ev_w, rng), 2 => mut_es(&mut tp.ev_m, rng), 3 => tp.mult_root = Some([0u8; 32]), 4 => tp.ev_q.0[0] ^= 1, _ => tp.w0.0[0] = u64::MAX } } "merge tab" }
                29 => { mut_hashes(&mut t.merge.groots, rng); "merge.groots" } 30 => { mut_es(&mut t.merge.fin, rng); "merge.fin" }
                31 => { t.merge.queries.pop(); "merge.queries pop" }
                32 | 33 => { let n = t.merge.queries.len(); if n > 0 { let i = rng.below(n); let q = &mut t.merge.queries[i];
                    match rng.below(6) { 0 => { q.ops.pop(); } 1 => { q.rows.pop(); } 2 => { q.rows.push(Vec::new()); } 3 => { if let Some(r) = q.rows.iter_mut().find(|r| !r.is_empty()) { r.pop(); } }
                        4 => { if let Some((c, pth)) = q.ops.first_mut() { if rng.below(2) == 0 { c.pop(); } else { mut_hashes(pth, rng); } } }
                        _ => { match rng.below(8) { 5 => mut_hashes(&mut q.pa, rng), 6 => mut_hashes(&mut q.pq, rng), k => { if let Some(r) = q.rows.iter_mut().flat_map(|r| r.iter_mut()).next() { match k { 0 => mut_u64s(&mut r.main, rng), 1 => mut_u64s(&mut r.aux, rng), 2 => mut_u64s(&mut r.q, rng), 3 => mut_u64s(&mut r.mult, rng), 4 => mut_hashes(&mut r.pm, rng), _ => mut_hashes(&mut r.pmu, rng) } } } } } } } "merge query" }
                34 => { t.batch_root[0] ^= 1; "batch_root (unused in flush mode?)" }
                35 => { t.merge.multi_bytes += 1; "multi_bytes (not part of the proof)" }
                36 => { t.audit.multi_bytes += 1; "audit.multi_bytes (not part of the proof)" }
                _ => { let i = rng.below(m.roots.len().max(1)); if let Some(r) = m.roots.get_mut(i) { r[0] ^= 1; } "block root changed" }
            } }
    }
}
/// usage: review stepfuzz ROUNDS
pub fn stepfuzz(a: &[String]) {
    let rounds: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(300);
    let p = params(); let (tb, m, logb) = (40usize, 80usize, 4usize); let mut rng = Rng(0x0BAD_C0DE_5EED_1234);
    let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb);
    // snapshots just before a flush epoch (first flush: no old index; later: with an old index) and before an ordinary epoch
    let mut snaps: Vec<(Ledger, Auditor, Vec<(Vec<u8>, Vec<u8>)>, bool)> = Vec::new();
    for ep in 1..=14 { let items = items_pad(&format!("e{}", ep), 30); let will_flush = srv.list.len() + items.len() >= m;
        if will_flush || ep == 2 { snaps.push((srv.clone(), aud.clone(), items.clone(), will_flush)); }
        assert!(aud.step(&srv.append(&items)).is_some()); }
    println!("stepfuzz: {} snapshots ({} before a flush)", snaps.len(), snaps.iter().filter(|s| s.3).count());
    std::panic::set_hook(Box::new(|_| {}));
    let (mut tried, mut panics) = (0usize, 0usize); let mut acc: std::collections::BTreeMap<&'static str, (usize, usize, usize)> = Default::default(); let mut first: Vec<String> = Vec::new(); let mut same = 0usize;
    for r in 0..rounds {
        let (s0, a0, items, fl) = &snaps[r % snaps.len()]; let (mut s, mut a) = (s0.clone(), a0.clone()); let mut msg = s.append(items); let honest = s.digest();
        // a mutation counts only if it changes the message as it would be sent (a mutation of the flush part of a message without a
        // flush, or one that writes back the value that was there, changes nothing; fields that are not part of the proof are not sent)
        let wire = |m: &EpochMsg| (m.tags.clone(), m.roots.clone(), m.cut, m.kept.clone(), m.flush.as_ref().map(|(t, d)| (crate::jtrans(t), crate::jdigest(d))));
        let w0 = wire(&msg); let what = mut_msg(&mut msg, &mut rng, p.g); if wire(&msg) == w0 { same += 1; continue; } tried += 1; let before = a.digest();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.step(&msg)));
        let e = acc.entry(what).or_insert((0, 0, 0)); e.0 += 1;
        match res { Err(_) => { panics += 1; if first.len() < 10 { first.push(format!("PANIC in Auditor::step after mutation {:?} (flush epoch: {})", what, fl)); } }
            Ok(Some(d)) => { if d.same(&honest) { e.1 += 1; } else { e.2 += 1; } }
            Ok(None) => { if !a.digest().same(&before) { first.push(format!("STATE CHANGED ON REJECT after {:?}", what)); } } }
    }
    let _ = std::panic::take_hook();
    let wrong: usize = acc.values().map(|v| v.1).sum();
    println!("stepfuzz: mutated messages tried={} (another {} mutations left the message as sent unchanged and are not counted) panics={} | changed messages accepted with the honest server's digest={} (must be 0)", tried, same, panics, wrong);
    println!("   mutation: tried / accepted with the honest digest / accepted with another digest");
    for (k, v) in &acc { println!("   {:44} {:>5} {:>5} {:>5}", k, v.0, v.1, v.2); }
    for s in &first { println!("   {}", s); }
    // ef_decode on random bytes
    let (mut n_ok, mut n_bad, mut pan) = (0usize, 0usize, 0usize);
    for i in 0..400_000 {
        let len = rng.below(40); let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        if len >= 5 && i % 2 == 0 { b[1] = 0; b[2] = 0; b[3] = 0; b[0] = rng.below(24) as u8; b[4] = rng.below(48) as u8; }
        match std::panic::catch_unwind(|| ef_decode(&b, 40)) { Err(_) => pan += 1,
            Ok(Some(t)) => { n_ok += 1; let l = b[4] as usize; if t.windows(2).any(|w| w[0] > w[1]) || t.iter().any(|x| x >> 40 != 0) || ef_encode_l(&t, l) != b { n_bad += 1; } }
            Ok(None) => {} }
    }
    println!("stepfuzz: ef_decode on 400000 random strings: accepted={} of which not sorted / out of range / not the unique encoding for their l={} panics={}", n_ok, n_bad, pan);
}

/// 9. the new index digest of a flush has a field nobody checks: groots[0]
fn groots0() {
    let p = params(); let (tb, m, logb) = (40usize, 60usize, 4usize);
    let mut srv = Ledger::new(p, tb, m, logb); let mut a1 = Auditor::new(p, tb, logb); let mut a2 = Auditor::new(p, tb, logb);
    let mut it = items_pad("g", 70); it.push((b"alice".to_vec(), b"key".to_vec()));
    let mut msg = srv.append(&it); assert!(msg.flush.is_some());
    let d1 = a1.step(&msg).unwrap();
    let before = msg.flush.as_ref().unwrap().1.groots[0];
    msg.flush.as_mut().unwrap().1.groots[0] = [0xAB; 32];
    let d2 = a2.step(&msg);
    println!("groots0: honest value of groots[0] in the new index digest = {:02x?}...", &before[..4]);
    println!("groots0: auditor accepts the same flush with groots[0] replaced by 0xAB..AB: {} | the two auditors' digests compare equal (LDigest::same): {}", d2.is_some(), d2.as_ref().map(|d| d.same(&d1)).unwrap_or(false));
    if let Some(d2) = d2 {
        let pf = srv.try_lookup_range(b"alice", true, 0, 1).unwrap();
        let r1 = verify_lookup_range(&p, tb, logb, &d1, b"alice", &pf, true, 0, 1).map(|x| x.0.len()); let r2 = verify_lookup_range(&p, tb, logb, &d2, b"alice", &pf, true, 0, 1).map(|x| x.0.len());
        println!("groots0: one lookup proof verified against digest 1 / digest 2: {:?} / {:?}", r1, r2);
    }
}

/// 10. honest writers whose own block / seal tags collide (labels ground for tb = 33): completeness and order
fn honestcollide() {
    let p = params(); let tb = 33usize; let labs = [("g-3081135", 1, 3, "tau=sigma"), ("g-51652825", 5, 8, "tau=tau"), ("g-259544426", 0, 5, "tau=tau"), ("g-610951957", 3, 4, "tau=tau"), ("g-670226107", 2, 5, "tau=sigma"), ("g-655480494", 1, 9, "tau=tau")];
    for (l, b1, b2, kind) in labs { let lh = label_hash(l.as_bytes());
        let ok = if kind == "tau=tau" { block_tag(&lh, b1, tb) == block_tag(&lh, b2, tb) } else { block_tag(&lh, b1, tb) == seal_tag(&lh, b2, tb) }; assert!(ok, "label {} does not collide as recorded", l); }
    let (mut runs, mut bad, mut reads) = (0usize, 0usize, 0usize); let mut rng = Rng(4242);
    for c in 1..=3usize { for flush in [false, true] { for burst in [1usize, 2, 5, 40] {
        let logb = 4; let mut srv = Ledger::new(p, tb, if flush { 50 } else { usize::MAX }, logb); srv.c = c; let mut aud = Auditor::new(p, tb, logb); runs += 1;
        let mut truth: Vec<Vec<(u64, H)>> = vec![Vec::new(); labs.len()];
        for ep in 1..=(40 / burst.min(40)).max(3) as u64 + 2 {
            let mut items = items_pad(&format!("hc-{}-{}-{}-{}", c, flush, burst, ep), 3);
            for (li, (l, _, _, _)) in labs.iter().enumerate() { let k = if burst == 1 { 1 } else { rng.below(burst + 1) }; for i in 0..k { let v = format!("v-{}-{}", ep, i).into_bytes(); truth[li].push((ep, value_hash(&v))); items.push((l.as_bytes().to_vec(), v)); } }
            // interleave the writers so that entries of different labels alternate
            let n = items.len(); for i in (1..n).rev() { let j = rng.below(i + 1); if items[i].0 != items[j].0 { let lo = i.min(j); let hi = i.max(j); if !items[lo + 1..hi].iter().any(|x| x.0 == items[i].0 || x.0 == items[j].0) { items.swap(i, j); } } }
            if !aud.step(&srv.append(&items)).map(|d| d.same(&srv.digest())).unwrap_or(false) { bad += 1; println!("honestcollide: auditor mismatch"); }
            let dg = aud.digest();
            for (li, (l, _, _, _)) in labs.iter().enumerate() {
                let want: Vec<(u64, H)> = truth[li].iter().rev().cloned().collect(); reads += 1;
                let (_, ra) = ask(&srv, &p, tb, logb, &dg, l.as_bytes(), true, 0, ep); let (_, rn) = ask(&srv, &p, tb, logb, &dg, l.as_bytes(), false, 0, ep);
                let ga = ra.map(|x| x.0.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>()); let gn = rn.map(|x| x.0.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>());
                if ga != Some(want.clone()) || gn != Some(want.iter().take(1).cloned().collect()) { bad += 1; if bad < 6 { println!("honestcollide: MISMATCH label {} c {} flush {} burst {} epoch {}: wrote {} entries, history shows {:?}", l, c, flush, burst, ep, want.len(), ga.map(|x| x.len())); } }
            }
        }
    } } }
    println!("honestcollide: {} runs (c=1..3, with/without flush, bursts 1/2/5/40), {} reads of 6 self-colliding honest labels, mismatches with what was written={}", runs, reads, bad);
}

/// a tag list written with no low bits packs 8 tags into a byte; it is not the encoder's split and must be rejected, as must a
/// canonically encoded message that would exceed the pending cap
fn efamp(a: &[String]) {
    let bytes: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(1 << 20);
    let p = params(); let (tb, logb) = (40usize, 10usize); let mut aud = Auditor::new(p, tb, logb);
    let n = bytes * 8; let mut tags = (n as u32).to_le_bytes().to_vec(); tags.push(0); tags.extend(std::iter::repeat(0xFFu8).take(bytes));
    let roots: Vec<H> = blocks(0, n).iter().map(|_| [9u8; 32]).collect(); let msg = EpochMsg { tags, roots, flush: None, cut: 0, kept: Vec::new() };
    let t0 = std::time::Instant::now(); let r = aud.step(&msg); let dt = t0.elapsed();
    let honest: Vec<u64> = vec![0; max_pending(logb) + 1]; let big = EpochMsg { tags: ef_encode(&honest, tb), roots: blocks(0, honest.len()).iter().map(|_| [9u8; 32]).collect(), flush: None, cut: 0, kept: Vec::new() };
    println!("efamp: message of {} bytes claiming {} tags with no low bits: accepted={} in {:?} (must be false) | canonically encoded message with {} equal tags (one more than the pending cap): accepted={} (must be false) | auditor holds {} pending tags",
        msg.stream_bytes(), n, r.is_some(), dt, honest.len(), aud.step(&big).is_some(), aud.list.len());
}

/// auditor work when every tag falls into one pending bucket, one message per tag, up to the pending cap: must grow linearly
fn audquad() {
    let p = params(); let tb = 40usize;
    for skew in [false, true] {
        let mut out = Vec::new();
        for (logb, n) in [(8usize, 16_000usize), (9, 32_000), (10, 64_000)] {
            let mut aud = Auditor::new(p, tb, logb); let mut bytes = 0usize; let mut rng = Rng(5);
            let msgs: Vec<EpochMsg> = (0..n).map(|i| { let t = if skew { ((i as u64 + 1) << logb) & ((1u64 << tb) - 1) } else { (rng.next() as u64) & ((1u64 << tb) - 1) };
                let m = EpochMsg { tags: ef_encode(&[t], tb), roots: blocks(i, 1).iter().map(|_| [7u8; 32]).collect(), flush: None, cut: 0, kept: Vec::new() }; bytes += m.stream_bytes(); m }).collect();
            let t0 = std::time::Instant::now(); let mut acc = 0usize; for m in &msgs { acc += aud.step(m).is_some() as usize; } let dt = t0.elapsed();
            let extra = max_pending(logb) - n + 1; let over = EpochMsg { tags: ef_encode(&(0..extra as u64).collect::<Vec<_>>(), tb), roots: blocks(n, extra).iter().map(|_| [7u8; 32]).collect(), flush: None, cut: 0, kept: Vec::new() };
            let hashes = aud.hashes; let over_acc = aud.step(&over).is_some();
            out.push(format!("{} messages ({} bytes, cap {}): accepted {} in {:.2?} = {:.1} us each ({} hash calls); a message that would exceed the cap accepted={} (must be false)", n, bytes, max_pending(logb), acc, dt, dt.as_secs_f64() * 1e6 / n as f64, hashes, over_acc));
        }
        println!("audquad {}:", if skew { "every tag in the same pending bucket" } else { "uniform tags" }); for l in out { println!("   {}", l); }
    }
}
/// 13. slot-class capacity with the colliding labels spread over many epochs and flushes
fn slotspread() {
    let p = params(); let (tb, logb) = (40usize, 5usize); let jtop = p.j(p.g - 1); let mask = (1u64 << jtop) - 1;
    let mut labs: Vec<Vec<u8>> = Vec::new(); let mut i = 0u64; let want = p.b * p.g + 4;
    while labs.len() < want { let l = format!("evil-{}", i).into_bytes(); i += 1; if tag_of(&label_hash(&l), tb) & mask == 0x0777 & mask { labs.push(l); } }
    let mut srv = Ledger::new(p, tb, 60, logb); let mut aud = Auditor::new(p, tb, logb); let mut used = 0; let mut flushes = 0;
    std::panic::set_hook(Box::new(|_| {}));
    for ep in 1..=60u64 {
        let mut it = items_pad(&format!("sp{}", ep), 20); if used < labs.len() { it.push((labs[used].clone(), b"key".to_vec())); used += 1; }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let msg = srv.append(&it); (msg.flush.is_some(), aud.step(&msg).is_some()) }));
        match r { Ok((f, a)) => { flushes += f as usize; assert!(a); }
            Err(e) => { let _ = std::panic::take_hook(); println!("slotspread: one colliding single-entry label per epoch among 20 honest ones (class of 2^{} slots, b*g = {}): the honest server panicked with {:?} at epoch {} after {} flushes, when its pending list held colliding label number {}", jtop, p.b * p.g, e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned()), ep, flushes, used); return; } }
    }
    let _ = std::panic::take_hook(); println!("slotspread: no failure in 60 epochs ({} flushes, {} colliding labels)", flushes, used);
}

/// 14. one position that nobody can open, listed under the seal tag (or the entry tag) of a label's current block
fn unopenable() {
    let p = params(); let (tb, logb) = (40usize, 5usize);
    for under_seal in [true, false] {
        let mut srv = Ledger::new(p, tb, 100, logb); let mut aud = Auditor::new(p, tb, logb); let v = b"victim".to_vec(); let lh = label_hash(&v); let mut ok = true;
        let rd = |srv: &Ledger, aud: &Auditor, all: bool, upto: u64| -> String { let dg = aud.digest(); match srv.try_lookup_range(&v, all, 0, upto) { None => "prover fails".to_string(), Some(pf) => match verify_lookup_range(&p, tb, logb, &dg, &v, &pf, all, 0, upto) { None => "REJECTED".to_string(), Some(x) => format!("{} entries", x.0.len()) } } };
        for e in 0..2 { let mut it = items_pad(&format!("u{}{}", under_seal, e), 6); it.push((v.clone(), format!("key{}", e).into_bytes())); ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false); }
        let before = rd(&srv, &aud, true, 2);
        srv.raw.push(Row { tag: if under_seal { seal_tag(&lh, 0, tb) } else { block_tag(&lh, 0, tb) }, lh, vh: [0u8; 32], role: GARBAGE_ROLE, epoch: None, lpos: None });
        ok &= aud.step(&srv.append(&items_pad(&format!("u{}x", under_seal), 6))).map(|d| d.same(&srv.digest())).unwrap_or(false);
        let after = (rd(&srv, &aud, false, 3), rd(&srv, &aud, true, 3), rd(&srv, &aud, true, 2));
        // the owner goes on writing; later the pending tags are flushed
        let mut later = Vec::new();
        for e in 3..12 { let mut it = items_pad(&format!("u{}{}", under_seal, e), 12); if e < 7 { it.push((v.clone(), format!("key{}", e).into_bytes())); } ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false); if e == 3 || e == 11 { later.push((rd(&srv, &aud, false, srv.epoch), rd(&srv, &aud, true, srv.epoch))); } }
        println!("unopenable ({}): auditor accepted everything={} flushed={} | history before={} | after the garbage position: newest={} history={} history as of the epoch before={} | after the owner's next entry: newest={} history={} | after 4 more entries and a flush: newest={} history={}",
            if under_seal { "listed under the seal tag of block 0" } else { "listed under the entry tag of block 0" }, ok, srv.has_index, before, after.0, after.1, after.2, later[0].0, later[0].1, later[1].0, later[1].1);
    }
}

/// 15. targeted variant of the slot-class attack: a third party fills the address class of a victim's NEXT block tag
fn slotvictim() {
    let p = params(); let (tb, logb) = (40usize, 5usize); let jtop = p.j(p.g - 1); let mask = (1u64 << jtop) - 1;
    let alice = b"alice".to_vec(); let lh = label_hash(&alice); let target = block_tag(&lh, 1, tb) & mask;      // block 1 of alice: public, predictable
    let mut labs: Vec<Vec<u8>> = Vec::new(); let mut i = 0u64; let mut hashes = 0u64; let want = p.b * p.g - 2;
    while labs.len() < want { let l = format!("mallory-{}", i).into_bytes(); i += 1; hashes += 1; if tag_of(&label_hash(&l), tb) & mask == target { labs.push(l); } }
    let mut srv = Ledger::new(p, tb, 60, logb); let mut aud = Auditor::new(p, tb, logb); let mut ok = true; let mut ep = 0;
    let rd = |srv: &Ledger, aud: &Auditor| verify_lookup_range(&p, tb, logb, &aud.digest(), &alice, &srv.try_lookup_range(&alice, true, 0, srv.epoch).unwrap(), true, 0, srv.epoch).map(|x| x.0.len());
    // alice fills block 0 (3 entries); mallory registers its labels, two per epoch, among ordinary traffic
    for k in 0..3 { ep += 1; let mut it = items_pad(&format!("sv{}", ep), 20); it.push((alice.clone(), format!("alice-key-{}", k).into_bytes())); ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false); }
    for ch in labs.chunks(2) { ep += 1; let mut it = items_pad(&format!("sv{}", ep), 20); for l in ch { it.push((l.clone(), b"mallory-key".to_vec())); } ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false); }
    while !srv.list.is_empty() { ep += 1; ok &= aud.step(&srv.append(&items_pad(&format!("sv{}", ep), 20))).map(|d| d.same(&srv.digest())).unwrap_or(false); }
    println!("slotvictim: {} labels ground for the class of alice's block-1 tag ({} hashes, {} address bits); honest server and auditor fine so far={} epochs={} | alice's history={:?}", labs.len(), hashes, jtop, ok, ep, rd(&srv, &aud));
    std::panic::set_hook(Box::new(|_| {}));
    let mut wrote = 0;
    for k in 3..6 {
        let mut it = items_pad(&format!("sva{}", k), 20); it.push((alice.clone(), format!("alice-key-{}", k).into_bytes()));
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let msg = srv.append(&it); (msg.flush.is_some(), aud.step(&msg).is_some()) }));
        match r { Ok(_) => { wrote += 1; } Err(e) => { let _ = std::panic::take_hook(); println!("slotvictim: alice's update number {} (entry {} of her block 1): the honest server PANICKED at the flush with {:?}", k + 1, k - 2, e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned())); return; } }
    }
    let _ = std::panic::take_hook(); println!("slotvictim: no failure; alice wrote {} more entries, history={:?}", wrote, rd(&srv, &aud));
}

// ---------------------------------------------------------------------------------------------------------------------------
// 16. exhaustive check of the real reader on a small universe: every assignment of "first valid seal" epochs to blocks 0..NB-1 over
//     epochs 1..T (or never), two ordinary entries in every (block, epoch), decoy leaves; the reader's accepted answers for every
//     digest, every (since, upto) and both modes are compared with the definition of section 8.2 re-implemented here from the text.
fn my_sets(b: usize) -> (Vec<usize>, Vec<usize>) {
    let (mut yes, mut no) = (Vec::new(), Vec::new());
    let mut ask = |s: usize| -> bool { if s < b { yes.push(s); true } else { no.push(s); false } };
    if ask(0) { let mut k = 1; while ask((1usize << k) - 1) { k += 1; } let (mut lo, mut hi) = ((1usize << (k - 1)) - 1, (1usize << k) - 1); while hi - lo > 1 { let mid = (lo + hi) / 2; if ask(mid) { lo = mid; } else { hi = mid; } } }
    (yes, no)
}
fn my_search(sealed: &dyn Fn(usize) -> bool) -> usize {
    if !sealed(0) { return 0; } let mut k = 1; while sealed((1usize << k) - 1) { k += 1; }
    let (mut lo, mut hi) = ((1usize << (k - 1)) - 1, (1usize << k) - 1); while hi - lo > 1 { let mid = (lo + hi) / 2; if sealed(mid) { lo = mid; } else { hi = mid; } } hi
}
/// visible sequence at cut-off t, oldest first: (value, epoch)
fn my_visible(e: &[u64], t: u64, per: usize) -> Vec<(Vec<u8>, u64)> {
    let inf = u64::MAX; let et = |s: usize| -> u64 { if s < e.len() && e[s] <= t { e[s] } else { inf } }; let mut out = Vec::new();
    for b in 0..=e.len() {
        let (plus, minus) = my_sets(b);
        let touched = |b: usize| -> Option<(u64, u64)> { let (plus, minus) = my_sets(b); if plus.iter().any(|s| et(*s) == inf) { return None; } let start = plus.iter().map(|s| et(*s)).max().unwrap_or(0); let end = minus.iter().map(|s| et(*s)).min().unwrap_or(inf); if start <= end { Some((start, end)) } else { None } };
        let _ = (&plus, &minus);
        if let Some((start, end)) = touched(b) { for ep in 1..=t { if start <= ep && ep <= end { for i in 0..per { out.push((format!("o-{}-{}-{}", b, ep, i).into_bytes(), ep)); } } } }
        // the sealing entry of block b is the last entry of block b: visible if block b + 1 is touched and was opened by it
        if b < e.len() { if let Some((start, _)) = touched(b + 1) { if et(b) == start { out.push((format!("s-{}", b).into_bytes(), et(b))); } } }
    }
    out
}
pub fn exhaust(a: &[String]) {
    let nb: usize = a.first().map(|s| s.parse().unwrap()).unwrap_or(6); let tmax: u64 = a.get(1).map(|s| s.parse().unwrap()).unwrap_or(3); let per: usize = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(2);
    let flush: bool = a.get(3).map(|s| s == "flush").unwrap_or(false); let stride: usize = a.get(4).map(|s| s.parse().unwrap()).unwrap_or(1);
    let p = params(); let (tb, logb) = (40usize, 3usize); let lab = b"x".to_vec(); let lh = label_hash(&lab);
    let total = (tmax as usize + 1).pow(nb as u32); let (mut runs, mut checks, mut bad) = (0usize, 0usize, 0usize); let mut first: Vec<String> = Vec::new();
    let mut code = 0usize;
    while code < total {
        let mut e = vec![0u64; nb]; let mut c = code; for s in 0..nb { let d = (c % (tmax as usize + 1)) as u64; c /= tmax as usize + 1; e[s] = if d == 0 { u64::MAX } else { d }; }
        code += stride; runs += 1;
        let mut srv = Ledger::new(p, tb, if flush { 40 } else { usize::MAX }, logb); let mut aud = Auditor::new(p, tb, logb); let mut snaps: Vec<(Ledger, LDigest)> = Vec::new();
        for t in 1..=tmax {
            let mut rows: Vec<Row> = Vec::new();
            let row = |tag: u64, v: Vec<u8>, role: u64| Row { tag, lh, vh: value_hash(&v), role, epoch: None, lpos: None };
            for b in 0..=nb { for i in 0..per { rows.push(row(block_tag(&lh, b, tb), format!("o-{}-{}-{}", b, t, i).into_bytes(), 2 * b as u64)); } }
            for s in 0..nb {
                if e[s] == t { rows.push(row(seal_tag(&lh, s, tb), format!("s-{}", s).into_bytes(), 2 * s as u64 + 1)); rows.push(row(seal_tag(&lh, s, tb), format!("dup-same-epoch-{}", s).into_bytes(), 2 * s as u64 + 1)); }
                if e[s] != u64::MAX && e[s] + 1 == t { rows.push(row(seal_tag(&lh, s, tb), format!("dup-later-{}", s).into_bytes(), 2 * s as u64 + 1)); }
                if e[s] != u64::MAX && e[s] == t + 1 { rows.push(row(seal_tag(&lh, s, tb), format!("decoy-entry-role-under-seal-tag-{}", s).into_bytes(), 2 * s as u64)); rows.push(row(seal_tag(&lh, s, tb), format!("decoy-other-block-role-{}", s).into_bytes(), 2 * s as u64 + 3)); }
                if t == 1 { rows.push(row(block_tag(&lh, s, tb), format!("decoy-seal-role-under-entry-tag-{}", s).into_bytes(), 2 * s as u64 + 1)); }
            }
            srv.raw = rows; let msg = srv.append(&[]); let d = aud.step(&msg); assert!(d.map(|d| d.same(&srv.digest())).unwrap_or(false)); snaps.push((srv.clone(), aud.digest()));
        }
        let want_beta = |t: u64| my_search(&|s: usize| s < nb && e[s] <= t);
        for (di, (sv, dg)) in snaps.iter().enumerate() {
            let now = di as u64 + 1;
            for upto in 0..=now { let full: Vec<(Vec<u8>, u64)> = my_visible(&e, upto, per);
                for since in 0..=upto + 1 { if di + 1 != snaps.len() && !(since == 0 && upto == now) && (since + upto) % 2 == 0 { continue; }
                    let want: Vec<(u64, H)> = full.iter().rev().filter(|x| x.1 >= since).map(|x| (x.1, value_hash(&x.0))).collect();
                    for all in [true, false] {
                        checks += 1; let pf = sv.try_lookup_range(&lab, all, since, upto);
                        let got = pf.as_ref().and_then(|pf| verify_lookup_range(&p, tb, logb, dg, &lab, pf, all, since, upto));
                        let w: Vec<(u64, H)> = if all { want.clone() } else { want.iter().take(1).cloned().collect() };
                        let ok = match &got { Some((h, beta)) => h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>() == w && *beta == want_beta(upto), None => false };
                        if !ok { bad += 1; if first.len() < 6 { first.push(format!("e={:?} digest {} all {} since {} upto {}: want {} entries beta {}, got {:?}", e.iter().map(|x| if *x == u64::MAX { 0 } else { *x }).collect::<Vec<_>>(), now, all, since, upto, w.len(), want_beta(upto), got.map(|g| (g.0.len(), g.1)))); } }
                    }
                }
            }
        }
    }
    println!("exhaust: blocks 0..{} with seal epochs in {{never, 1..{}}}, {} ordinary entries per (block, epoch), decoys, flush={}: {} of {} assignments, {} reader answers (every digest, every upto, since, both modes) compared with the definition: mismatches={}", nb - 1, tmax, per, flush, runs, total, checks, bad);
    for s in &first { println!("   {}", s); }
}

/// 17. the ledger depends on the process-global cell layout switch table::LIMBS (1 for the ledger, default 4): with the wrong value
///     the verifiers must refuse instead of accepting flushes whose index nobody can read
fn limbs4() {
    let p = params(); let (tb, logb) = (40usize, 4usize); let v = b"alice".to_vec();
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let mut srv = Ledger::new(p, tb, 50, logb); let mut aud = Auditor::new(p, tb, logb); let mut ok = true; let mut msgs = Vec::new();
    for e in 0..4 { let mut it = items_pad(&format!("l{}", e), 20); if e == 0 { it.push((v.clone(), b"key".to_vec())); } let m = srv.append(&it); ok &= aud.step(&m).map(|d| d.same(&srv.digest())).unwrap_or(false); msgs.push(m); }
    let pf = srv.try_lookup_range(&v, true, 0, srv.epoch).unwrap(); let dg = aud.digest();
    let r1 = verify_lookup_range(&p, tb, logb, &dg, &v, &pf, true, 0, srv.epoch).map(|x| x.0.len());
    let mut a2 = Auditor::new(p, tb, logb);
    table::LIMBS.store(4, std::sync::atomic::Ordering::Relaxed);
    let r4 = verify_lookup_range(&p, tb, logb, &dg, &v, &pf, true, 0, srv.epoch).map(|x| x.0.len()); let s4 = a2.step(&msgs[0]).is_some();
    table::LIMBS.store(1, std::sync::atomic::Ordering::Relaxed);
    let other = verify_lookup_range(&p, tb + 1, logb, &dg, &v, &pf, true, 0, srv.epoch).is_some() || verify_lookup_range(&Params { q: p.q + 1, ..p }, tb, logb, &dg, &v, &pf, true, 0, srv.epoch).is_some();
    println!("limbs4: correct cell layout: auditor accepted all (incl. flush)={} lookup={:?} | wrong global layout (4 limbs): lookup accepted={} auditor step accepted={} | reader with another tag length or query count accepts the same digest={} (the last three must be false)", ok, r1, r4.is_some(), s4, other);
}
