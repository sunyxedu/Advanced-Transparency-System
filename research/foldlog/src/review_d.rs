//! Review D: experiments of the second independent reviewer of the ledger layer (private copy).
//! Own implementation of the visible-sequence definition (spec 8.2), written from the text; no code shared with `walk`,
//! `path_sets`, `ledger_oracle` or `my_visible`.
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::fri::Params;
use crate::ledger::*;
use crate::merkle::H;
use crate::table::{self, Entry};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering::Relaxed;

pub fn params() -> Params { Params { rho: 3, a: 2, j0: 3, g: 7, q: 20, b: 4 } }
pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 >> 11 }
    pub fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

// ------------------------------------------------------------------------------------------------------------------------------
// The definition, from the text of 8.2.
/// What every auditor holds after the accepted messages: one (tag, epoch) per log position; and what each position opens to
/// (None = nobody can open it).
#[derive(Clone, Default)]
pub struct World { pub tags: Vec<(u64, u64)>, pub leaves: Vec<Option<Leaf>> }
pub const INF: u64 = u64::MAX;

/// The search of 8.2 for a given "is block s sealed" predicate: ask 0, 1, 3, 7, ... until one is unsealed or the next one would
/// be at or above the cap; then bisect between the last sealed block and the first unsealed one (the cap itself is never asked:
/// it cannot be sealed).  Returns (answer, blocks answered "sealed", blocks answered "unsealed").
pub fn d_search(cap: usize, sealed: &dyn Fn(usize) -> bool) -> (usize, Vec<usize>, Vec<usize>) {
    let (mut yes, mut no) = (Vec::new(), Vec::new());
    let mut last_sealed: Option<usize> = None; let mut k = 0u32; let first_open: usize;
    loop {
        let g = (1usize << k) - 1;
        if g >= cap { first_open = cap; break; }
        if sealed(g) { yes.push(g); last_sealed = Some(g); k += 1; } else { no.push(g); first_open = g; break; }
    }
    let mut lo = match last_sealed { None => return (first_open, yes, no), Some(x) => x }; let mut hi = first_open;
    while hi - lo > 1 { let mid = lo + (hi - lo) / 2; if sealed(mid) { yes.push(mid); lo = mid; } else { no.push(mid); hi = mid; } }
    (hi, yes, no)
}
/// Visible sequence of the label at cut-off `upto`, OLDEST first, as (position, epoch, value hash), and the canonical block.
/// `nb`: block numbers 0..nb are examined (must exceed every block that has a seal candidate).
pub fn d_visible(w: &World, lh: &H, tb: usize, cap: usize, upto: u64, nb: usize) -> (Vec<Hit>, usize) {
    let belongs = |pos: usize, role: u64| -> bool { match &w.leaves[pos] { Some(lf) => lf.0 == *lh && lf.2 == w.tags[pos].1 && lf.3 == pos as u64 && lf.4 == role, None => false } };
    // seal(s): first leaf (by position) listed under sigma_s that belongs to the label with role 2s+1; only triples of epochs <= upto
    let seal_of = |s: usize| -> Option<usize> {
        if s >= cap { return None; } let st = seal_tag(lh, s, tb);
        (0..w.tags.len()).find(|&pos| w.tags[pos].0 == st && w.tags[pos].1 <= upto && belongs(pos, 2 * s as u64 + 1))
    };
    let top = nb.min(cap);                                        // blocks 0..=top can be answers
    let seals: Vec<Option<usize>> = (0..=top).map(seal_of).collect();
    let e = |s: usize| -> u64 { if s <= top { seals[s].map(|pos| w.tags[pos].1).unwrap_or(INF) } else { INF } };
    let (beta, _, _) = d_search(cap, &|s| e(s) != INF);
    let mut out: Vec<((usize, u8, u64), Hit)> = Vec::new();
    for b in 0..=top {
        let (ans, plus, minus) = d_search(cap, &|s| s < b); assert_eq!(ans, b);
        if b > 0 { assert!(plus.contains(&(b - 1))); } if b < cap { assert!(minus.contains(&b)); }
        if plus.iter().any(|s| e(*s) == INF) { continue; }
        let start = plus.iter().map(|s| e(*s)).max().unwrap_or(0); let end = minus.iter().map(|s| e(*s)).min().unwrap_or(INF);
        if start > end { continue; }                               // not touched
        let bt = block_tag(lh, b, tb);
        for pos in 0..w.tags.len() { let ep = w.tags[pos].1; if w.tags[pos].0 == bt && ep <= upto && start <= ep && ep <= end && belongs(pos, 2 * b as u64) { out.push(((b, 0, pos as u64), (pos as u64, ep, w.leaves[pos].unwrap().1))); } }
        if b > 0 { let pos = seals[b - 1].unwrap(); if w.tags[pos].1 == start { out.push(((b - 1, 1, pos as u64), (pos as u64, start, w.leaves[pos].unwrap().1))); } }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    (out.into_iter().map(|x| x.1).collect(), beta)
}
/// what a reader must get for (all, since, upto): newest first
pub fn d_answer(w: &World, lh: &H, tb: usize, cap: usize, all: bool, since: u64, upto: u64, nb: usize) -> (Vec<Hit>, usize) {
    let (v, beta) = d_visible(w, lh, tb, cap, upto, nb);
    let mut r: Vec<Hit> = v.into_iter().rev().filter(|x| x.1 >= since).collect(); if !all { r.truncate(1); }
    (r, beta)
}
pub fn world_push(w: &mut World, srv: &Ledger, msg: &EpochMsg, tb: usize, ep: u64) {
    for t in ef_decode(&msg.tags, tb).unwrap() { w.tags.push((t, ep)); }
    w.leaves = srv.leaves.iter().map(|lf| if lf.4 == GARBAGE_ROLE { None } else { Some(*lf) }).collect();
    assert_eq!(w.tags.len(), w.leaves.len());
}
pub type Ans = Option<(Vec<Hit>, usize)>;
pub fn ask(srv: &Ledger, p: &Params, tb: usize, logb: usize, dg: &LDigest, lab: &[u8], all: bool, since: u64, upto: u64) -> (Option<LProof>, Ans) {
    let pf = srv.try_lookup_range(lab, all, since, upto); let r = pf.as_ref().and_then(|pf| verify_lookup_range(p, tb, logb, dg, lab, pf, all, since, upto)); (pf, r)
}
// export for verify_ledger.py (same layout as `foldlog ledgerexport`)
fn jdg(d: &LDigest) -> String {
    format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size,
        d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, crate::hx(h))).collect::<Vec<_>>().join(","), crate::hx(&d.pend_root), crate::hx(&d.ph), d.index.as_ref().map(|x| crate::jdigest(x)).unwrap_or("null".into()))
}
fn jans(r: &Ans) -> String { match r { None => "null".into(), Some((h, beta)) => format!("{{\"hits\":[{}],\"beta\":{}}}", h.iter().map(|y| format!("[{},{},\"{}\"]", y.0, y.1, crate::hx(&y.2))).collect::<Vec<_>>().join(","), beta) } }
fn jcase(dg: &LDigest, label: &[u8], all: bool, since: u64, upto: u64, what: &str, pf: &LProof, r: &Ans) -> String {
    format!("{{\"digest\":{},\"label\":\"{}\",\"all\":{},\"since\":{},\"upto\":{},\"what\":\"{}\",\"proof\":{},\"rust\":{}}}", jdg(dg), String::from_utf8_lossy(label), all, since, upto, what, crate::review_b::jproof(pf), jans(r))
}
fn write_cases(file: &str, p: &Params, tb: usize, logb: usize, cases: &[String]) {
    let out = format!("{{\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"q\":{},\"deg\":{},\"tb\":{},\"logb\":{},\"max_blocks_log\":{},\"cases\":[\n{}\n]}}\n", p.rho, p.a, p.j0, p.g, p.b, p.q, crate::gf::DEG, tb, logb, MAX_BLOCKS_LOG.load(Relaxed), cases.join(",\n"));
    std::fs::write(file, out).expect("write");
}

pub fn run(a: &[String]) {
    table::LIMBS.store(1, Relaxed);
    let rest = if a.is_empty() { &a[..] } else { &a[1..] };
    match a.first().map(|s| s.as_str()).unwrap_or("") {
        "exh" => exh(rest),
        "randtree" => randtree(rest),
        "flushfuzz" => flushfuzz(rest),
        "emptyext" => emptyext(rest),
        "capshift" => capshift(rest),
        "caprec" => caprec(),
        "deepexport" => deepexport(rest),
        "rebuildcost" => rebuildcost(),
        "honestc" => honestc(rest),
        "wrap" => wrap(),
        "pyws" => pyws(rest),
        other => println!("unknown reviewd command {:?}", other),
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 1. Exhaustive: every assignment of first-valid-seal epochs to blocks 0..NB-1 over epochs 1..T (or never), with small block caps,
//    several ordinary entries per (block, epoch) -- also in blocks at and beyond the cap --, several seal candidates per epoch
//    (invalid ones before and after the valid one, in the same and in neighbouring epochs), seal candidates for blocks at and
//    beyond the cap.  Every digest, every upto, every since, both modes; reader against the definition, and L2 directly.
/// usage: reviewd exh NB T PER CAPLOG [STRIDE] [THREADS]
pub fn exh(a: &[String]) {
    let g = |i: usize, d: usize| a.get(i).map(|s| s.parse().unwrap()).unwrap_or(d);
    let (nb, tmax, per, caplog, stride, threads) = (g(0, 4), g(1, 3) as u64, g(2, 2), g(3, 32), g(4, 1), g(5, 8));
    MAX_BLOCKS_LOG.store(caplog, Relaxed); let cap = max_blocks();
    let p = params(); let (tb, logb) = (40usize, 3usize); let lab = b"x".to_vec(); let lh = label_hash(&lab); let other = label_hash(b"someone else");
    let total = (tmax as usize + 1).pow(nb as u32);
    let work = |tid: usize| -> (usize, usize, usize, usize, Vec<String>) {
        let (mut runs, mut checks, mut bad, mut l2bad) = (0usize, 0usize, 0usize, 0usize); let mut first: Vec<String> = Vec::new();
        let mut code = tid * stride;
        while code < total {
            let mut e = vec![0u64; nb]; let mut c = code; for s in 0..nb { let d = (c % (tmax as usize + 1)) as u64; c /= tmax as usize + 1; e[s] = if d == 0 { INF } else { d }; }
            code += stride * threads; runs += 1;
            let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb); let mut w = World::default();
            let mut snaps: Vec<(Ledger, LDigest, World)> = Vec::new();
            for t in 1..=tmax {
                let mut rows: Vec<Row> = Vec::new();
                let row = |tag: u64, l: H, v: String, role: u64, epoch: Option<u64>, lpos: Option<u64>| Row { tag, lh: l, vh: value_hash(v.as_bytes()), role, epoch, lpos };
                for b in 0..=nb + 1 {
                    let bt = block_tag(&lh, b, tb);
                    for i in 0..per { rows.push(row(bt, lh, format!("o-{}-{}-{}", b, t, i), 2 * b as u64, None, None)); }
                    if (b + t as usize) % 3 == 0 { rows.push(row(bt, other, format!("xl-{}-{}", b, t), 2 * b as u64, None, None)); }           // another label's leaf under this tag
                    if (b + t as usize) % 4 == 1 { rows.push(row(bt, lh, format!("xr-{}-{}", b, t), 2 * b as u64 + 2, None, None)); }           // role of the next block
                    if (b + t as usize) % 5 == 2 { rows.push(row(bt, lh, format!("xe-{}-{}", b, t), 2 * b as u64, Some(t - 1), None)); }       // claims the previous epoch
                }
                for s in 0..nb {
                    let st = seal_tag(&lh, s, tb); let role = 2 * s as u64 + 1;
                    if e[s] == t {
                        // invalid candidates listed before the valid one in its own epoch (equal tags keep their order)
                        rows.push(row(st, other, format!("pre-otherlabel-{}", s), role, None, None));
                        rows.push(row(st, lh, format!("pre-entryrole-{}", s), 2 * s as u64, None, None));
                        rows.push(row(st, lh, format!("pre-wrongepoch-{}", s), role, Some(t + 1), None));
                        rows.push(row(st, lh, format!("s-{}", s), role, None, None));
                        rows.push(row(st, lh, format!("dup-same-epoch-{}", s), role, None, None));
                    }
                    if e[s] != INF && e[s] + 1 == t { rows.push(row(st, lh, format!("dup-later-{}", s), role, None, None)); }
                    if e[s] != INF && e[s] == t + 1 { rows.push(row(st, lh, format!("early-entryrole-{}", s), 2 * s as u64, None, None)); rows.push(row(st, lh, format!("early-otherblock-{}", s), role + 2, None, None)); rows.push(row(st, lh, format!("early-badpos-{}", s), role, None, Some(0))); }
                    if t == 1 { rows.push(row(block_tag(&lh, s, tb), lh, format!("sealrole-under-entrytag-{}", s), role, None, None)); }
                }
                // seal candidates for the two blocks after the assigned ones (they matter only if they are at or above the cap: never read)
                for s in nb..nb + 2 { if s >= cap && t == 1 + (s as u64 % tmax) { rows.push(row(seal_tag(&lh, s, tb), lh, format!("s-beyond-{}", s), 2 * s as u64 + 1, None, None)); } }
                srv.raw = rows; let msg = srv.append(&[]); let d = aud.step(&msg); assert!(d.map(|d| d.same(&srv.digest())).unwrap_or(false));
                world_push(&mut w, &srv, &msg, tb, t); snaps.push((srv.clone(), aud.digest(), w.clone()));
            }
            let mut by_digest: Vec<Vec<Vec<Hit>>> = Vec::new();     // [digest][upto] = full history answer
            for (di, (sv, dg, wd)) in snaps.iter().enumerate() {
                let now = di as u64 + 1; let mut per_upto = Vec::new();
                for upto in 0..=now {
                    for since in 0..=upto + 1 { for all in [true, false] {
                        let want = d_answer(wd, &lh, tb, cap, all, since, upto, nb + 2);
                        let (_, got) = ask(sv, &p, tb, logb, dg, &lab, all, since, upto); checks += 1;
                        if got.as_ref() != Some(&want) { bad += 1; if first.len() < 4 { first.push(format!("e={:?} digest {} all {} since {} upto {}: want ({} entries, beta {}), got {:?}", e.iter().map(|x| if *x == INF { 0 } else { *x }).collect::<Vec<_>>(), now, all, since, upto, want.0.len(), want.1, got.as_ref().map(|g| (g.0.len(), g.1)))); } }
                        if all && since == 0 { per_upto.push(got.map(|x| x.0).unwrap_or_default()); }
                    } }
                }
                by_digest.push(per_upto);
            }
            // L2 on the reader's own answers: the answer for upto = t is the same from every digest >= t, and it is the newer answer restricted to epochs <= t
            for di in 0..by_digest.len() { for t in 0..=di + 1 {
                let here = &by_digest[di][t];
                if t >= 1 && here != &by_digest[t - 1][t] { l2bad += 1; }
                let newest = &by_digest[di][di + 1]; let restricted: Vec<Hit> = newest.iter().filter(|x| x.1 <= t as u64).cloned().collect();
                if &restricted != here || !newest.ends_with(here) { l2bad += 1; if first.len() < 6 { first.push(format!("L2 e={:?} digest {} upto {}", e, di + 1, t)); } }
            } }
        }
        (runs, checks, bad, l2bad, first)
    };
    let res: Vec<(usize, usize, usize, usize, Vec<String>)> = std::thread::scope(|s| { let hs: Vec<_> = (0..threads).map(|t| { let work = &work; s.spawn(move || work(t)) }).collect(); hs.into_iter().map(|h| h.join().unwrap()).collect() });
    let (mut runs, mut checks, mut bad, mut l2bad) = (0, 0, 0, 0); let mut first = Vec::new();
    for r in res { runs += r.0; checks += r.1; bad += r.2; l2bad += r.3; first.extend(r.4); }
    println!("reviewd exh: cap 2^{} = {}, blocks 0..{} with first-valid-seal epochs in {{never, 1..{}}}, {} ordinary entries per (block, epoch) in blocks 0..{}, decoys: {} of {} assignments, {} reader answers compared with the reviewer's definition: mismatches={} | L2 violations on the reader's own answers={}", caplog, cap, nb - 1, tmax, per, nb + 1, runs, total, checks, bad, l2bad);
    for s in first.iter().take(8) { println!("   {}", s); }
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 2. Random larger trees (deeper bisection, the cap inside the tree): seal epochs drawn in several styles (random, nearly in order,
//    two values only, "inner nodes late / lowest nodes early", all equal), random ordinary entries and decoys.
/// usage: reviewd randtree SEEDS NB T CAPLOG [THREADS]
pub fn randtree(a: &[String]) {
    let g = |i: usize, d: usize| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (seeds, nb, tmax, caplog, threads) = (g(0, 200), g(1, 40), g(2, 4) as u64, g(3, 32), g(4, 8));
    MAX_BLOCKS_LOG.store(caplog, Relaxed); let cap = max_blocks();
    let p = params(); let (tb, logb) = (40usize, 5usize); let lab = b"y".to_vec(); let lh = label_hash(&lab); let other = label_hash(b"someone else");
    let work = |tid: usize| -> (usize, usize, usize, usize, (usize, usize, usize), Vec<String>) {
        let (mut runs, mut checks, mut bad, mut l2bad) = (0usize, 0usize, 0usize, 0usize); let mut maxp = (0usize, 0usize, 0usize); let mut first: Vec<String> = Vec::new();
        let mut seed = tid;
        while seed < seeds {
            let mut rng = Rng(0x1234_5678_9ABC_DEF1 ^ ((seed as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)));
            let style = seed % 6; let mut e = vec![INF; nb];
            for s in 0..nb {
                let r = rng.below(100); let rnd = 1 + rng.below(tmax as usize) as u64; let mono = 1 + (s as u64 * tmax) / nb as u64; let pow2 = (s + 1).is_power_of_two(); let two = [1, tmax][rng.below(2)];
                e[s] = match style {
                    0 => if r < 85 { rnd } else { INF },
                    1 => if r < 94 { mono } else if r < 98 { rnd } else { INF },
                    2 => if r < 92 { two } else { INF },
                    3 => if r < 96 { if !pow2 && s % 2 == 0 { 1 } else { tmax } } else { rnd },
                    4 => if r < 97 { (tmax + 1) / 2 } else { INF },
                    _ => if r < 50 { rnd } else if r < 90 { mono } else { INF },
                };
            }
            seed += threads; runs += 1;
            let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb); let mut w = World::default();
            let mut snaps: Vec<(Ledger, LDigest, World)> = Vec::new();
            for t in 1..=tmax {
                let mut rows: Vec<Row> = Vec::new();
                let row = |tag: u64, l: H, v: String, role: u64, epoch: Option<u64>| Row { tag, lh: l, vh: value_hash(v.as_bytes()), role, epoch, lpos: None };
                for b in 0..=nb + 1 {
                    let bt = block_tag(&lh, b, tb); let k = if style == 3 { [0usize, 0, 0, 0, 1][rng.below(5)] } else { [0usize, 0, 1, 1, 2][rng.below(5)] };
                    for i in 0..k { rows.push(row(bt, lh, format!("o-{}-{}-{}", b, t, i), 2 * b as u64, None)); }
                    match rng.below(24) { 0 => rows.push(row(bt, other, format!("xl-{}-{}", b, t), 2 * b as u64, None)), 1 => rows.push(row(bt, lh, format!("xr-{}-{}", b, t), 2 * b as u64 + 2, None)), 2 => rows.push(row(bt, lh, format!("xe-{}-{}", b, t), 2 * b as u64, Some(t + 1))), _ => {} }
                }
                for s in 0..nb {
                    let st = seal_tag(&lh, s, tb); let role = 2 * s as u64 + 1;
                    if e[s] == t { if rng.below(3) == 0 { rows.push(row(st, lh, format!("pre-{}", s), 2 * s as u64, None)); } rows.push(row(st, lh, format!("s-{}", s), role, None)); if rng.below(4) == 0 { rows.push(row(st, lh, format!("dup-{}", s), role, None)); } }
                    else if e[s] < t && rng.below(6) == 0 { rows.push(row(st, lh, format!("late-{}", s), role, None)); }
                    else if e[s] > t && rng.below(6) == 0 { rows.push(row(st, lh, format!("early-bad-{}", s), role + 2, None)); }
                }
                srv.raw = rows; let msg = srv.append(&[]); let d = aud.step(&msg); assert!(d.map(|d| d.same(&srv.digest())).unwrap_or(false));
                world_push(&mut w, &srv, &msg, tb, t); snaps.push((srv.clone(), aud.digest(), w.clone()));
            }
            let mut by_digest: Vec<Vec<Vec<Hit>>> = Vec::new();
            for (di, (sv, dg, wd)) in snaps.iter().enumerate() {
                let now = di as u64 + 1; let mut per_upto = Vec::new();
                for upto in 0..=now { for since in 0..=upto + 1 { for all in [true, false] {
                    let want = d_answer(wd, &lh, tb, cap, all, since, upto, nb + 2);
                    let (pf, got) = ask(sv, &p, tb, logb, dg, &lab, all, since, upto); checks += 1;
                    if !all && since == 0 { if let Some(pf) = &pf { if pf.probes.len() > maxp.0 { maxp = (pf.probes.len(), want.0.len(), style); } } }
                    if got.as_ref() != Some(&want) { bad += 1; if first.len() < 4 { first.push(format!("seed {} style {} digest {} all {} since {} upto {}: want ({} entries, beta {}), got {:?}", seed - threads, style, now, all, since, upto, want.0.len(), want.1, got.as_ref().map(|g| (g.0.len(), g.1)))); } }
                    if all && since == 0 { per_upto.push(got.map(|x| x.0).unwrap_or_default()); }
                } } }
                by_digest.push(per_upto);
            }
            for di in 0..by_digest.len() { for t in 0..=di + 1 {
                let here = &by_digest[di][t];
                if t >= 1 && here != &by_digest[t - 1][t] { l2bad += 1; }
                let newest = &by_digest[di][di + 1]; let restricted: Vec<Hit> = newest.iter().filter(|x| x.1 <= t as u64).cloned().collect();
                if &restricted != here || !newest.ends_with(here) { l2bad += 1; }
            } }
        }
        (runs, checks, bad, l2bad, maxp, first)
    };
    let res: Vec<(usize, usize, usize, usize, (usize, usize, usize), Vec<String>)> = std::thread::scope(|s| { let hs: Vec<_> = (0..threads).map(|t| { let work = &work; s.spawn(move || work(t)) }).collect(); hs.into_iter().map(|h| h.join().unwrap()).collect() });
    let (mut runs, mut checks, mut bad, mut l2bad) = (0, 0, 0, 0); let mut maxp = (0usize, 0usize, 0usize); let mut first = Vec::new();
    for r in res { runs += r.0; checks += r.1; bad += r.2; l2bad += r.3; if r.4 .0 > maxp.0 { maxp = r.4; } first.extend(r.5); }
    println!("reviewd randtree: cap 2^{} = {}, {} random seal assignments over blocks 0..{} and epochs 1..{} (6 styles), {} reader answers (every digest, upto, since, both modes) compared with the reviewer's definition: mismatches={} | L2 violations on the reader's own answers={} | largest newest-value proof: {} probes for an answer of {} entries (style {})", caplog, cap, runs, nb - 1, tmax, checks, bad, l2bad, maxp.0, maxp.1, maxp.2);
    for s in first.iter().take(8) { println!("   {}", s); }
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 3. Flushes with server-chosen cut and kept sets (and the server's own lag logic), honest and dishonest labels, small caps:
//    auditor accepts with the server's digest; tampered cut / kept; the multiset pending + index cells is one triple per position;
//    reader answers (history, newest, ranges, earlier epochs) against the definition; honest histories complete; mutated proofs.
/// usage: reviewd flushfuzz SEEDS EPOCHS CAPLOG [SEED0] [EXPORT_PREFIX|-] [CASES_PER_FILE]
pub fn flushfuzz(a: &[String]) {
    let g = |i: usize, d: usize| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    let (seeds, epochs, caplog, seed0, per_file) = (g(0, 8), g(1, 30) as u64, g(2, 32), g(3, 0), g(5, 150));
    let export: Option<String> = a.get(4).cloned().filter(|s| s != "-");
    MAX_BLOCKS_LOG.store(caplog, Relaxed); let cap = max_blocks(); let p = params();
    let mut st = BTreeMap::<String, usize>::new(); let mut first_bad: Vec<String> = Vec::new();
    macro_rules! bump { ($k:expr) => { *st.entry($k.to_string()).or_insert(0) += 1; }; }
    macro_rules! bad { ($k:expr, $($arg:tt)*) => { *st.entry(format!("!! {}", $k)).or_insert(0) += 1; if first_bad.len() < 12 { first_bad.push(format!("{}: {}", $k, format!($($arg)*))); } }; }
    for seed in seed0..seed0 + seeds {
        let mut rng = Rng(0xA076_1D64_78BD_642F ^ ((seed as u64 + 1).wrapping_mul(0xE703_7ED1_A0B4_28DB)));
        let mut rb = crate::review_b::Rng(0x5851_F42D_4C95_7F2D ^ (seed as u64 + 1));
        let builtin = seed % 4 == 3; let tb = [40usize, 33, 44][seed % 3]; let logb = if builtin { 4 } else { 3 + seed % 3 }; let c = 1 + (seed / 3) % 3;
        let mut srv = Ledger::new(p, tb, if builtin { 30 + 10 * (seed % 5) } else { usize::MAX }, logb); srv.c = c; if builtin { srv.lag = ((seed / 4) % 4) as u64; }
        let mut aud = Auditor::new(p, tb, logb); let mut w = World::default(); let pcap = max_pending(logb);
        let labels: Vec<Vec<u8>> = vec![format!("vic-{}-0", seed).into_bytes(), format!("vic-{}-1", seed).into_bytes(), format!("hon-{}-0", seed).into_bytes(), format!("hon-{}-1", seed).into_bytes()];
        let lhs: Vec<H> = labels.iter().map(|l| label_hash(l)).collect();
        let mut truth: Vec<Vec<(u64, H)>> = vec![Vec::new(); 4];
        let mut hist: Vec<Vec<Option<Vec<Hit>>>> = vec![vec![Some(Vec::new())]; 4];
        let mut cases: Vec<String> = Vec::new();
        for ep in 1..=epochs {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..3 + rng.below(4)).map(|k| (format!("pad-{}-{}-{}", seed, ep, k).into_bytes(), b"v".to_vec())).collect();
            for li in 2..4 { let k = [0usize, 0, 1, 1, 2, 3, 6][rng.below(7)]; for i in 0..k { let v = format!("h-{}-{}-{}", li, ep, i).into_bytes(); truth[li].push((ep, value_hash(&v))); items.push((labels[li].clone(), v)); } }
            for li in 0..2 { if rng.below(3) == 0 { for i in 0..1 + rng.below(3) { items.push((labels[li].clone(), format!("own-{}-{}", ep, i).into_bytes())); } } }
            let nraw = [0usize, 2, 4, 8][rng.below(4)];
            for _ in 0..nraw {
                let li = rng.below(2); let lh = lhs[li]; let b = match rng.below(10) { 0..=5 => rng.below(6), 6..=8 => [0usize, 1, 3, 7][rng.below(4)], _ => 6 + rng.below(4) };
                let is_seal = rng.below(5) < 2; let tag = if is_seal { seal_tag(&lh, b, tb) } else { block_tag(&lh, b, tb) };
                let role = match rng.below(12) { 0 => 2 * b as u64 + !is_seal as u64, 1 => (2 * rng.below(10) + rng.below(2)) as u64, _ => 2 * b as u64 + is_seal as u64 };
                let epoch = match rng.below(30) { 0 => Some(ep + 1), 1 => Some(ep.saturating_sub(1)), _ => None };
                let leaf_lh = if rng.below(25) == 0 { lhs[1 - li] } else { lh };
                srv.raw.push(Row { tag, lh: leaf_lh, vh: value_hash(format!("raw-{}-{}", ep, rng.below(1 << 20)).as_bytes()), role, epoch, lpos: None });
            }
            let size_before = srv.mmr.size() as u64;
            let mut msg = srv.append(&items); let size = srv.mmr.size() as u64;
            let force = srv.list.len() + 80 > pcap;
            if !builtin && !srv.list.is_empty() && (force || rng.below(3) == 0) {
                let cut = if force { size } else { match rng.below(7) { 0 | 1 => size, 2 => size_before.max(1), 3 => 1 + rng.below(size as usize) as u64, 4 => srv.list[rng.below(srv.list.len())].1 + 1, 5 => srv.list[0].1 + 1, _ => size } };
                // (after the review: a cut must come right after a pending position, so the reviewer's cut is moved down to the nearest such place)
                let cut = srv.list.iter().map(|x| x.1).filter(|x| *x < cut).max().map(|x| x + 1).unwrap_or(cut);
                let keep_p = if force { 0 } else { [0usize, 0, 0, 10, 50, 90][rng.below(6)] };
                let mut keep: HashSet<u64> = HashSet::new(); for x in srv.list.iter() { if x.1 < cut && rng.below(100) < keep_p { keep.insert(x.1); } }
                let es: Vec<Entry> = srv.list.iter().filter(|x| x.1 < cut && !keep.contains(&x.1)).map(cell).collect();
                if es.is_empty() { bump!("manual flush skipped: nothing below the cut to insert"); } else {
                    let (t, left) = srv.index.flush(es, true);
                    if t.is_none() { bump!("manual flush skipped: nothing could be placed (the index reports it and stays unchanged)"); } else { let t = t.unwrap();
                        if !left.is_empty() { bump!("flush messages in which the index left tags over"); }
                        for c in &left { keep.insert(c.seq); }
                        let mut kept: Vec<u64> = keep.iter().cloned().collect(); kept.sort_unstable();
                        let rest: Vec<(u64, u64, u64)> = srv.list.iter().filter(|x| x.1 >= cut || keep.contains(&x.1)).cloned().collect();
                        // (after the review: the message's cut comes right after the last inserted position; left-over positions above it are not listed)
                        let cut = srv.list.iter().filter(|x| x.1 < cut && !keep.contains(&x.1)).map(|x| x.1).max().unwrap() + 1; kept.retain(|x| *x < cut);
                        srv.pending.clear(); srv.pending.insert(&rest); srv.list = rest; srv.has_index = true;
                        msg.flush = Some((t, srv.index.digest())); msg.cut = cut; msg.kept = kept;
                    }
                }
            }
            if msg.flush.is_some() { bump!("flush messages"); if !msg.kept.is_empty() { bump!("flush messages with kept positions"); } if msg.cut < size { bump!("flush messages with the cut below the log size"); } if msg.cut <= size_before { bump!("flush messages with the cut at or below the previous log size"); } }
            let before = aud.clone();
            let d = aud.step(&msg);
            if !d.map(|d| d.same(&srv.digest())).unwrap_or(false) { bad!("AUDITOR REJECTED OR DIGEST MISMATCH", "seed {} (builtin {}) ep {} flush {} cut {} kept {} pending {}", seed, builtin, ep, msg.flush.is_some(), msg.cut, msg.kept.len(), srv.list.len()); break; }
            bump!("epochs accepted with the server's digest");
            world_push(&mut w, &srv, &msg, tb, ep);
            // --- tampering with cut / kept of an accepted flush message
            if msg.flush.is_some() {
                let honest_dg = aud.digest(); let (cut0, kept0) = (msg.cut, msg.kept.clone());
                let pend_before: Vec<u64> = before.list.iter().map(|x| x.1).chain(size_before..size).collect();
                let mut variants: Vec<(&'static str, u64, Vec<u64>)> = Vec::new();
                variants.push(("cut-1", cut0 - 1, kept0.iter().cloned().filter(|x| *x + 1 < cut0).collect()));
                variants.push(("cut+1", cut0 + 1, kept0.clone()));
                variants.push(("cut=0", 0, Vec::new()));
                variants.push(("cut beyond the log", size + 1, kept0.clone()));
                if !kept0.is_empty() {
                    let mut k = kept0.clone(); k.remove(rng.below(k.len())); variants.push(("kept: one removed", cut0, k));
                    let mut k = kept0.clone(); let x = k[rng.below(k.len())]; k.push(x); k.sort_unstable(); variants.push(("kept: duplicate", cut0, k));
                    if kept0.len() > 1 { let mut k = kept0.clone(); k.reverse(); variants.push(("kept: reversed", cut0, k)); }
                }
                if let Some(x) = pend_before.iter().cloned().find(|x| *x < cut0 && !kept0.contains(x)) { let mut k = kept0.clone(); k.push(x); k.sort_unstable(); variants.push(("kept: a flushed position added", cut0, k)); }
                if let Some(x) = (0..cut0).find(|x| !pend_before.contains(x)) { let mut k = kept0.clone(); k.push(x); k.sort_unstable(); variants.push(("kept: a position that is not pending", cut0, k)); }
                { let mut k = kept0.clone(); k.push(cut0); variants.push(("kept: the cut itself", cut0, k)); }
                if let Some(x) = pend_before.iter().cloned().find(|x| *x > cut0) { let mut k = kept0.clone(); k.push(x); k.sort_unstable(); variants.push(("kept: a pending position above the cut", cut0, k)); }
                for (what, cut, kept) in variants {
                    msg.cut = cut; msg.kept = kept; let mut a2 = before.clone();
                    match a2.step(&msg) {
                        None => { bump!("tampered cut/kept: rejected"); }
                        Some(d2) => { if d2.same(&honest_dg) && a2.list == aud.list { bump!(format!("tampered cut/kept: accepted with the identical state ({})", what)); } else { bad!("TAMPERED CUT/KEPT ACCEPTED WITH ANOTHER STATE", "seed {} ep {} {}", seed, ep, what); } }
                    }
                }
                msg.cut = cut0; msg.kept = kept0;
            }
            // --- L4: pending triples (auditor) + index cells (the tables the accepted index digest commits to) = one triple per position
            {
                let n = w.tags.len(); let mut cnt = vec![0u8; n]; let mut okv = true; let mut in_index = 0usize;
                for x in &aud.list { if (x.1 as usize) < n && w.tags[x.1 as usize] == (x.0, x.2) { cnt[x.1 as usize] += 1; } else { okv = false; } }
                for t in srv.index.levels.iter().flatten() { for s in &t.slots { for e in s { let pos = e.seq as usize; in_index += 1; if pos < n && e.vh[0] == e.seq && w.tags[pos] == (e.lh[0], e.epoch) && e.addr == e.lh[0] as u32 { cnt[pos] += 1; } else { okv = false; } } } }
                if !okv || cnt.iter().any(|c| *c != 1) || aud.list.len() + in_index != n || aud.list.windows(2).any(|x| x[0].1 >= x[1].1) { bad!("L4 MULTISET", "seed {} ep {}: pending {} index {} positions {}", seed, ep, aud.list.len(), in_index, n); } else { bump!("L4: pending + index = one triple per position, checked after every epoch"); }
                if in_index > 0 { bump!("epochs with a non-empty index"); }
            }
            // --- readers
            let dg = aud.digest(); let exp_now = export.is_some() && (ep % 4 == 0 || ep == epochs);
            for li in 0..4 {
                let lab = &labels[li]; let lh = lhs[li]; let nbk = 14 + (srv.versions.get(&lh).copied().unwrap_or(0) as usize) / c;
                let mut qs: Vec<(bool, u64, u64)> = vec![(true, 0, ep), (false, 0, ep)];
                for _ in 0..3 { let t = 1 + rng.below(ep as usize) as u64; let s = rng.below(t as usize + 2) as u64; qs.push((rng.below(2) == 0, s, t)); qs.push((rng.below(2) == 0, s, ep)); qs.push((true, 0, t)); }
                let mut full: Option<Vec<Hit>> = None;
                for (qi, (all, s, t)) in qs.iter().cloned().enumerate() {
                    let (pf, r) = ask(&srv, &p, tb, logb, &dg, lab, all, s, t); let want = d_answer(&w, &lh, tb, cap, all, s, t, nbk);
                    bump!("reader answers compared with the definition");
                    if r.as_ref() != Some(&want) { bad!("READER != DEFINITION", "seed {} ep {} label {} all {} since {} upto {}: want ({} entries, block {}) got {:?} (prover gave a proof: {})", seed, ep, li, all, s, t, want.0.len(), want.1, r.as_ref().map(|x| (x.0.len(), x.1)), pf.is_some()); }
                    if qi == 0 { full = r.as_ref().map(|x| x.0.clone()); *st.entry("visible entries in the newest histories (sum)".to_string()).or_insert(0) += want.0.len(); let mb = st.entry("largest canonical block".to_string()).or_insert(0); *mb = (*mb).max(want.1); }
                    if all && s == 0 { if let Some(Some(then)) = hist[li].get(t as usize) { bump!("L2: answers about earlier epochs compared with the answers given at that digest"); if r.as_ref().map(|x| &x.0) != Some(then) { bad!("L2 EARLIER ANSWER CHANGED", "seed {} ep {} label {} upto {}", seed, ep, li, t); } } }
                    let pf = match pf { Some(pf) => pf, None => continue };
                    if exp_now && cases.len() < per_file && rng.below(3) == 0 { cases.push(jcase(&dg, lab, all, s, t, "intact", &pf, &r)); }
                    // L1: damaged proofs and proofs presented for another question: an accepted one must give the definition's answer
                    let others: Vec<LProof> = [(!all, s, t), (all, 0, ep), (true, s, ep)].iter().filter_map(|(a2, s2, t2)| srv.try_lookup_range(lab, *a2, *s2, *t2)).collect();
                    for _ in 0..3 {
                        let mut x = pf.clone(); let same_q = rb.below(4) != 0; if same_q || rb.below(2) == 0 { for _ in 0..1 + rb.below(2) { crate::review_b::mutate(&mut x, &mut rb, &others); } }
                        let (qa, qs2, qu) = if same_q { (all, s, t) } else { match rb.below(5) { 0 => (!all, s, t), 1 => (all, s.saturating_sub(1), t), 2 => (all, s, (t + 1).min(ep)), 3 => (all, s + 1, t), _ => (all, s, t.saturating_sub(1)) } };
                        if x == pf && (qa, qs2, qu) == (all, s, t) { continue; }
                        let r2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify_lookup_range(&p, tb, logb, &dg, lab, &x, qa, qs2, qu)));
                        bump!("damaged proofs / proofs for another question: tried");
                        let r2 = match r2 { Err(_) => { bad!("PANIC IN verify_lookup_range", "seed {} ep {} label {}", seed, ep, li); continue; } Ok(r) => r };
                        if let Some(ans) = &r2 { bump!("damaged proofs / proofs for another question: accepted"); let want2 = d_answer(&w, &lh, tb, cap, qa, qs2, qu, nbk); if ans != &want2 { bad!("L1 SECOND ANSWER", "seed {} ep {} label {} all {} since {} upto {}", seed, ep, li, qa, qs2, qu); } }
                        if exp_now && cases.len() < per_file && (r2.is_some() || rb.below(2) == 0) { cases.push(jcase(&dg, lab, qa, qs2, qu, "damaged", &x, &r2)); }
                    }
                }
                if li >= 2 {
                    let wantt: Vec<(u64, H)> = truth[li].iter().rev().cloned().collect(); bump!("L6: honest writers' histories compared with what was written");
                    if full.as_ref().map(|h| h.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>()) != Some(wantt) { bad!("L6 HONEST HISTORY", "seed {} ep {} label {} c {} wrote {} shown {:?}", seed, ep, li, c, truth[li].len(), full.as_ref().map(|h| h.len())); }
                }
                if let (Some(now), Some(Some(prev))) = (&full, hist[li].last()) { bump!("L2: prefix property between consecutive digests"); if !(now.len() >= prev.len() && now[now.len() - prev.len()..] == prev[..] && now[..now.len() - prev.len()].iter().all(|x| x.1 == ep)) { bad!("L2 PREFIX", "seed {} ep {} label {}", seed, ep, li); } }
                hist[li].push(full);
            }
        }
        if let Some(f) = &export { let name = format!("{}.{}.json", f, seed); write_cases(&name, &p, tb, logb, &cases); *st.entry("exported cases".to_string()).or_insert(0) += cases.len(); }
    }
    println!("reviewd flushfuzz: cap 2^{} = {}, seeds {}..{}, {} epochs each (every 4th seed uses the server's own flush threshold and lag; the others flush with a reviewer-chosen cut and kept set)", caplog, cap, seed0, seed0 + seeds, epochs);
    for (k, v) in &st { println!("  {:100} {}", k, v); }
    for s in &first_bad { println!("  FIRST BAD: {}", s); }
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 4. An honest server whose flush can place none of the tags below the cut publishes a flush with an empty insert list.
/// usage: reviewd emptyext [RUNS]
pub fn emptyext(a: &[String]) {
    let p = params(); let (tb, logb) = (40usize, 4usize); let mask = (1u64 << p.j0) - 1;
    let target = tag_of(&label_hash(b"user-0"), tb) & mask; let mut labs: Vec<Vec<u8>> = Vec::new(); let mut i = 0u64;
    while labs.len() < 5 { let l = format!("user-{}", i).into_bytes(); i += 1; if tag_of(&label_hash(&l), tb) & mask == target { labs.push(l); } }
    println!("emptyext: labels {:?}: the first five of user-0..user-{} whose tags agree in the low {} bits (the slot of the smallest level)", labs.iter().map(|l| String::from_utf8_lossy(l).to_string()).collect::<Vec<_>>(), i - 1, p.j0);
    let mut srv = Ledger::new(p, tb, 1, logb); let mut aud = Auditor::new(p, tb, logb);
    let it: Vec<(Vec<u8>, Vec<u8>)> = labs[..4].iter().map(|l| (l.clone(), b"k".to_vec())).collect();
    let m1 = srv.append(&it); let r1 = aud.step(&m1).map(|d| d.same(&srv.digest())).unwrap_or(false);
    let m2 = srv.append(&[(labs[4].clone(), b"k".to_vec())]);
    let r2 = aud.step(&m2).map(|d| d.same(&srv.digest()));
    println!("emptyext: honest server, honest writers, flush threshold m = 1 | epoch 1 (four labels): flush={} auditor accepted={} | epoch 2 (the fifth label): flush={} cut={} kept={:?} -> auditor: {}", m1.flush.is_some(), r1, m2.flush.is_some(), m2.cut, m2.kept, match r2 { None => "REJECTED".to_string(), Some(x) => format!("accepted, same digest={}", x) });
    let mut later = Vec::new();
    for k in 0..3 { let m = srv.append(&[(format!("later-{}", k).into_bytes(), b"k".to_vec())]); later.push(aud.step(&m).is_some()); }
    println!("emptyext: the next three honest epochs accepted: {:?} | server: epoch {} index epoch {} / auditor: epoch {} index epoch {:?}", later, srv.epoch, srv.index.epoch, aud.epoch, aud.index.as_ref().map(|d| d.epoch));
    // how often does an honest toy-scale run hit it without anybody choosing labels?
    let runs: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(100);
    for (m, per) in [(1usize, 1usize), (2, 2), (3, 3)] {
        let mut hit = 0; let mut all_kept = 0usize; let mut first: Option<(usize, u64)> = None;
        for r in 0..runs {
            let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb);
            for ep in 1..=16u64 { let it: Vec<(Vec<u8>, Vec<u8>)> = (0..per).map(|k| (format!("rnd-{}-{}-{}-{}", m, r, ep, k).into_bytes(), b"v".to_vec())).collect(); let pend_before = srv.list.len(); let msg = srv.append(&it);
                if aud.step(&msg).is_none() { hit += 1; all_kept += (msg.flush.is_some() && msg.kept.len() == pend_before + per && msg.cut == srv.mmr.size() as u64) as usize; if first.is_none() { first = Some((r, ep)); } break; } }
        }
        println!("emptyext: {} honest runs with arbitrary (not chosen) labels, {} update(s) per epoch, m = {}, 16 epochs: runs in which the auditor rejected an honest epoch message = {} (first: run, epoch = {:?}); of these, the rejected message was a flush that kept every tag below its cut: {}", runs, per, m, hit, first, all_kept);
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 5. (Finding: MAX_BLOCKS_LOG was not validated: 64 gave max_blocks() = 1 in a release build, the shift wrapped, while
//    verify_ledger.py computed 2^64; 63 made `Walk::exp` shift by 64.)  The experiments below state what must hold after the fix.
pub fn capshift(a: &[String]) {
    // After the fix: the cap exponent is a parameter with the bound 62 (`params_ok`); a larger one is refused by auditors and readers,
    // in Rust and in verify_ledger.py, instead of being shifted.  The state is built at the largest allowed cap.
    let file = a.first().cloned().unwrap_or("results/d_cap64.json".into());
    MAX_BLOCKS_LOG.store(62, Relaxed);
    let p = params(); let (tb, logb) = (40usize, 3usize); let lab = b"capdemo".to_vec();
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); srv.c = 1; let mut aud = Auditor::new(p, tb, logb); let mut ok = true;
    ok &= aud.step(&srv.append(&[(lab.clone(), b"v0".to_vec())])).is_some();
    srv.forge.push(Forged::seal(&lab, 1, b"forged-seal-of-block-1")); srv.forge.push(Forged::entry(&lab, 2, b"entry-of-block-2"));
    ok &= aud.step(&srv.append(&[(lab.clone(), b"v1".to_vec())])).is_some();
    let dg = aud.digest(); let pfs: Vec<LProof> = [true, false].iter().map(|all| srv_at(&srv, &lab, *all, 2)).collect();
    let next = srv.append(&[(lab.clone(), b"v2".to_vec())]);
    let at62: Vec<Option<(usize, usize)>> = [true, false].iter().zip(pfs.iter()).map(|(all, pf)| verify_lookup_range(&p, tb, logb, &dg, &lab, pf, *all, 0, 2).map(|x| (x.0.len(), x.1))).collect();
    println!("capshift: cap exponent 62 (the largest allowed): params_ok={} auditor accepted={} | Rust reader (entries, canonical block), history and newest value: {:?}", params_ok(&p, tb, logb), ok, at62);
    assert!(at62.iter().all(|x| x.is_some()) && aud.clone().step(&next).is_some(), "the largest allowed exponent must work");
    let mut cases = Vec::new(); let mut all_refused = true;
    for e in [63usize, 64, 65, 200] {
        MAX_BLOCKS_LOG.store(e, Relaxed);
        let pok = params_ok(&p, tb, logb); let dge = aud.digest();                               // the digest an auditor with this exponent would publish
        let rd: Vec<bool> = [true, false].iter().zip(pfs.iter()).map(|(all, pf)| verify_lookup_range(&p, tb, logb, &dge, &lab, pf, *all, 0, 2).is_some()).collect();
        let st = aud.clone().step(&next).is_some();
        println!("capshift: cap exponent {}: params_ok={} | auditor accepts an honest epoch message={} | reader accepts (history, newest value)={:?}   (all must be false)", e, pok, st, rd);
        all_refused &= !pok && !st && rd.iter().all(|x| !x);
        if e == 64 { for (all, pf) in [true, false].iter().zip(pfs.iter()) { cases.push(jcase(&dge, &lab, *all, 0, 2, "intact", pf, &None)); } write_cases(&file, &p, tb, logb, &cases); }
    }
    println!("capshift: every exponent above 62 refused by params_ok, auditor and reader: {} | wrote {} (exponent 64; verify_ledger.py must reject both proofs)", all_refused, file);
    MAX_BLOCKS_LOG.store(32, Relaxed);
}
fn srv_at(srv: &Ledger, lab: &[u8], all: bool, upto: u64) -> LProof { srv.try_lookup_range(lab, all, 0, upto).expect("proof") }
pub fn caprec() {
    // The deepest walk at the largest allowed cap: seals forged at blocks 2^k - 1 for k = 0..61, all in one epoch.  It must return.
    MAX_BLOCKS_LOG.store(62, Relaxed);
    let p = params(); let (tb, logb) = (40usize, 3usize); let lab = b"deep".to_vec();
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb);
    for k in 0..62u32 { srv.forge.push(Forged::seal(&lab, ((1u128 << k) - 1) as usize, b"x")); }
    let ok = aud.step(&srv.append(&[])).is_some(); let dg = aud.digest();
    println!("caprec: cap exponent 62, cap = {}; 62 forged seals (blocks 2^k - 1, k = 0..61) accepted by the auditor: {}; running the reader's walk ...", max_blocks(), ok);
    use std::io::Write; std::io::stdout().flush().unwrap();
    let (pf, r) = ask(&srv, &p, tb, logb, &dg, &lab, true, 0, 1);
    println!("caprec: walk returned, probes = {:?}; verifier (entries, canonical block) = {:?}", pf.map(|p| p.probes.len()), r.map(|x| (x.0.len(), x.1)));
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 6. Depth and size of the walk at the default cap: seals forged at blocks 2^k - 1 (k = 0..31), all in one epoch.
pub fn deepexport(a: &[String]) {
    let file = a.first().cloned().unwrap_or("results/d_deep.json".into());
    let p = params(); let (tb, logb) = (40usize, 4usize); let lab = b"deep32".to_vec();
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb);
    for k in 0..32u32 { srv.forge.push(Forged::seal(&lab, (1usize << k) - 1, b"x")); }
    let ok = aud.step(&srv.append(&[])).is_some(); let dg = aud.digest();
    let t0 = std::time::Instant::now(); let (pf, r) = ask(&srv, &p, tb, logb, &dg, &lab, true, 0, 1); let dt = t0.elapsed();
    let (pn, rn) = ask(&srv, &p, tb, logb, &dg, &lab, false, 0, 1);
    println!("deepexport: 32 forged seals at blocks 2^k - 1 (k = 0..31) in one epoch, default cap 2^{}: auditor accepted={} | history: {} probes, (entries, canonical block)={:?}, prover + verifier {:?} | newest value: {} probes, {:?}", MAX_BLOCKS_LOG.load(Relaxed), ok, pf.as_ref().map(|p| p.probes.len()).unwrap_or(0), r.as_ref().map(|x| (x.0.len(), x.1)), dt, pn.as_ref().map(|p| p.probes.len()).unwrap_or(0), rn.as_ref().map(|x| (x.0.len(), x.1)));
    write_cases(&file, &p, tb, logb, &[jcase(&dg, &lab, true, 0, 1, "intact", pf.as_ref().unwrap(), &r)]);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 7. Auditor work in a flush epoch: the pending table is rebuilt from scratch, whatever the size of the flush.
pub fn rebuildcost() {
    let p = params(); let (tb, logb) = (40usize, 12usize); let n = max_pending(logb) - 16;
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb);
    let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("rc-{}", k).into_bytes(), b"v".to_vec())).collect();
    let m0 = srv.append(&items); let t = std::time::Instant::now(); let mut ok = aud.step(&m0).is_some();
    println!("rebuildcost: pending cap {} (logb {}); one epoch with {} tags: auditor {:?}, {} hash calls", max_pending(logb), logb, n, t.elapsed(), aud.hashes);
    for round in 0..4 {
        let mut msg = srv.append(&[(format!("rc-new-{}", round).into_bytes(), b"v".to_vec())]);
        let plain = round == 0;
        if !plain {
            let x = srv.list[0]; let cut = x.1 + 1;
            let (t, left) = srv.index.flush(vec![cell(&x)], true); assert!(left.is_empty()); let t = t.unwrap();
            let rest: Vec<(u64, u64, u64)> = srv.list.iter().filter(|y| y.1 >= cut).cloned().collect();
            srv.pending.clear(); srv.pending.insert(&rest); srv.list = rest; srv.has_index = true;
            msg.flush = Some((t, srv.index.digest())); msg.cut = cut; msg.kept = Vec::new();
        }
        let h0 = aud.hashes; let t = std::time::Instant::now(); let r = aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false); let dt = t.elapsed(); ok &= r;
        println!("rebuildcost: {} | message {} bytes | accepted with the server's digest={} | auditor {:?}, {} hash calls counted by the auditor, {} tags still pending", if plain { "one new tag, no flush           " } else { "one new tag, flush of ONE tag   " }, msg.stream_bytes() + msg.flush_bytes(), r, dt, aud.hashes - h0, aud.list.len());
    }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 8. L6 with block sizes at and above the cells of a slot, bursts, small flush thresholds and lags (several thresholds crossed
//    while a proof is in the making), honest server and honest writers only.
/// usage: reviewd honestc [EPOCHS]
pub fn honestc(a: &[String]) {
    let epochs: u64 = a.first().and_then(|s| s.parse().ok()).unwrap_or(30); let p = params(); let (tb, logb) = (40usize, 5usize);
    let (mut runs, mut reads, mut bad, mut rejected, mut flushes, mut kept_msgs, mut maxpend) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize); let mut first: Vec<String> = Vec::new();
    for &c in &[1usize, 3, 4, 5, 8, 16, 40] { for &m in &[5usize, 25, 60] { for &lag in &[0u64, 1, 3] {
        runs += 1; let mut rng = Rng(0x7777_1234 ^ ((c * 1000 + m * 10) as u64 + lag).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut srv = Ledger::new(p, tb, m, logb); srv.c = c; srv.lag = lag; let mut aud = Auditor::new(p, tb, logb);
        let labs: Vec<Vec<u8>> = (0..3).map(|i| format!("hc-{}-{}-{}-{}", c, m, lag, i).into_bytes()).collect(); let mut truth: Vec<Vec<(u64, H)>> = vec![Vec::new(); 3]; let mut dead = false;
        for ep in 1..=epochs {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..6 + rng.below(10)).map(|k| (format!("pad-{}-{}-{}-{}-{}", c, m, lag, ep, k).into_bytes(), b"v".to_vec())).collect();
            for li in 0..3 { let k = [0usize, 1, 1, 2, 5, 9][rng.below(6)]; for i in 0..k { let v = format!("v-{}-{}-{}", li, ep, i).into_bytes(); truth[li].push((ep, value_hash(&v))); items.push((labs[li].clone(), v)); } }
            let msg = srv.append(&items); if msg.flush.is_some() { flushes += 1; if !msg.kept.is_empty() { kept_msgs += 1; } } maxpend = maxpend.max(srv.list.len());
            if !aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false) { rejected += 1; dead = true; if first.len() < 6 { first.push(format!("AUDITOR REJECTED an honest message: c {} m {} lag {} epoch {} (flush {}, cut {}, kept {} of {} pending below the cut)", c, m, lag, ep, msg.flush.is_some(), msg.cut, msg.kept.len(), msg.kept.len())); } break; }
            let dg = aud.digest();
            for li in 0..3 {
                let want: Vec<(u64, H)> = truth[li].iter().rev().cloned().collect(); reads += 1;
                let (_, ra) = ask(&srv, &p, tb, logb, &dg, &labs[li], true, 0, ep); let (_, rn) = ask(&srv, &p, tb, logb, &dg, &labs[li], false, 0, ep);
                let t = 1 + rng.below(ep as usize) as u64; let s = rng.below(t as usize + 1) as u64; let (_, rr) = ask(&srv, &p, tb, logb, &dg, &labs[li], true, s, t);
                let wr: Vec<(u64, H)> = want.iter().filter(|x| x.0 >= s && x.0 <= t).cloned().collect(); let strip = |r: &Ans| r.as_ref().map(|x| x.0.iter().map(|y| (y.1, y.2)).collect::<Vec<_>>());
                if strip(&ra) != Some(want.clone()) || strip(&rn) != Some(want.iter().take(1).cloned().collect()) || strip(&rr) != Some(wr) { bad += 1; if first.len() < 6 { first.push(format!("L6: c {} m {} lag {} epoch {} label {}: wrote {}, history shows {:?}", c, m, lag, ep, li, want.len(), ra.as_ref().map(|x| x.0.len()))); } }
            }
        }
        let _ = dead;
    } } }
    println!("reviewd honestc: {} honest runs (c in 1,3,4,5,8,16,40; m in 5,25,60; lag in 0,1,3; {} epochs; bursts up to 9 entries per label and epoch): flushes={} (with kept tags: {}), largest pending table {} (cap {}) | honest epoch messages rejected by the auditor={} | reads (history, newest, one range each)={} mismatches with what was written={}", runs, epochs, flushes, kept_msgs, maxpend, max_pending(logb), rejected, reads, bad);
    for s in &first { println!("   {}", s); }
}

// ------------------------------------------------------------------------------------------------------------------------------
// 9. The server's per-label entry counter is a u32.
pub fn wrap() {
    let p = params(); let (tb, logb) = (40usize, 4usize); let lab = b"wrap".to_vec(); let lh = label_hash(&lab);
    for c in [1usize, 3] {
        let mut srv = Ledger::new(p, tb, usize::MAX, logb); srv.c = c; srv.versions.insert(lh, (u32::MAX - 1) as u64);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut out = Vec::new(); for k in 0..4 { srv.append(&[(lab.clone(), format!("v{}", k).into_bytes())]); let role = srv.leaves.last().unwrap().4; out.push((srv.versions[&lh], role / 2, role % 2 == 1)); } out }));
        println!("wrap: c = {}, default cap 2^32, counter preset to 2^32 - 2, four more entries -> (counter after, block the leaf claims, sealing role): {:?} (the counter must keep counting past 2^32)", c, r.ok());
    }
    // what a reader sees: cap 4 (so that the cap block is reached quickly), c = 1; six honest entries, then the counter is set to where it
    // stands after 2^32 - 1 entries, and the honest writer adds two more
    MAX_BLOCKS_LOG.store(2, Relaxed);
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); srv.c = 1; let mut aud = Auditor::new(p, tb, logb); let mut ok = true;
    for k in 0..6 { ok &= aud.step(&srv.append(&[(lab.clone(), format!("v{}", k).into_bytes())])).is_some(); }
    let before = ask(&srv, &p, tb, logb, &aud.digest(), &lab, true, 0, srv.epoch).1.map(|x| x.0.len());
    srv.versions.insert(lh, u32::MAX as u64);
    for k in 6..8 { ok &= aud.step(&srv.append(&[(lab.clone(), format!("v{}", k).into_bytes())])).is_some(); }
    let (_, r) = ask(&srv, &p, tb, logb, &aud.digest(), &lab, true, 0, srv.epoch);
    let shown: Vec<bool> = (0..8).map(|k| r.as_ref().map(|x| x.0.iter().any(|h| h.2 == value_hash(format!("v{}", k).as_bytes()))).unwrap_or(false)).collect();
    println!("wrap: honest server and writer, cap 4, c = 1: auditor accepted all={} | history after 6 entries: {:?} entries | counter then set to 2^32 - 1 and two more entries written: history has {:?} entries; entry k visible, k = 0..7: {:?} (all eight must be visible)", ok, before, r.as_ref().map(|x| x.0.len()), shown);
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

// ------------------------------------------------------------------------------------------------------------------------------
// 10. verify_ledger.py: `h32` checks the length of the hex STRING; bytes.fromhex skips ASCII whitespace, so a 64-character string
//     can decode to 31 bytes.  A leaf committed as H(0x20 | 63 bytes | epoch | position | role) then opens in two ways.
fn sha_parts(parts: &[&[u8]]) -> H { use sha2::{Digest as _, Sha256}; let mut h = Sha256::new(); for p in parts { h.update(p); } h.finalize().into() }
fn mmr_patch(m: &mut Mmr, k: usize, x: H) {
    m.layers[0][k] = x; let mut i = k;
    for l in 0..m.layers.len() - 1 { let par = i >> 1; if par < m.layers[l + 1].len() { let h = sha_parts(&[&[0x21], &m.layers[l][2 * par], &m.layers[l][2 * par + 1]]); m.layers[l + 1][par] = h; } else { break; } i = par; }
}
/// usage: reviewd pyws FILE
pub fn pyws(a: &[String]) {
    let file = a.first().cloned().unwrap_or("results/d_pyws.json".into());
    let p = params(); let (tb, logb) = (40usize, 4usize); let lab = b"alice".to_vec(); let lh = label_hash(&lab); let other = label_hash(b"nobody");
    let mut srv = Ledger::new(p, tb, usize::MAX, logb); let mut aud = Auditor::new(p, tb, logb); let mut ok = true;
    let pads = |e: u64| -> Vec<(Vec<u8>, Vec<u8>)> { (0..5).map(|k| (format!("pad-{}-{}", e, k).into_bytes(), b"v".to_vec())).collect() };
    // epoch 1: the owner's key
    let mut it = pads(1); it.push((lab.clone(), b"owner-key".to_vec())); ok &= aud.step(&srv.append(&it)).map(|d| d.same(&srv.digest())).unwrap_or(false);
    // epoch 2: the server lists one position under the seal tag of block 0 and commits a 96-byte "leaf" there; and it writes an
    //          ordinary, well-formed entry "attacker-key" into block 1
    let s0 = srv.mmr.size();
    srv.raw.push(Row { tag: seal_tag(&lh, 0, tb), lh, vh: [0u8; 32], role: GARBAGE_ROLE, epoch: None, lpos: None });
    srv.forge.push(Forged::entry(&lab, 1, b"attacker-key"));
    let mut msg = srv.append(&pads(2)); let n = srv.mmr.size() - s0;
    let k = (s0..srv.mmr.size()).find(|i| srv.leaves[*i].4 == GARBAGE_ROLE).unwrap();
    let v31: Vec<u8> = value_hash(b"anything")[..31].to_vec();
    let x = sha_parts(&[&[0x20], &lh, &v31, &2u64.to_le_bytes(), &(k as u64).to_le_bytes(), &1u64.to_le_bytes()]);      // 0x20 | lh (32) | 31 bytes | epoch 2 | position k | role 1
    mmr_patch(&mut srv.mmr, k, x);
    msg.roots = blocks(s0, n).iter().map(|(l, i)| srv.mmr.layers[*l][*i]).collect();
    ok &= aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false); let dg = aud.digest();
    // the Rust reader: position k cannot be opened, so no proof exists
    let rust_none = srv.try_lookup_range(&lab, false, 0, 2).is_none();
    // proof skeletons from the server's own walk, for the two readings of position k
    let mut cases = Vec::new(); let mut rust_acc = Vec::new();
    for (what, leaf_lh) in [("A: position k read as the sealing leaf of block 0", lh), ("B: position k read as some other label's leaf", other)] {
        let mut s2 = srv.clone(); s2.leaves[k] = (leaf_lh, [0u8; 32], 2, k as u64, 1);
        for all in [false, true] {
            let pf = s2.try_lookup_range(&lab, all, 0, 2).unwrap(); let r = verify_lookup_range(&p, tb, logb, &dg, &lab, &pf, all, 0, 2); rust_acc.push(r.is_some());
            cases.push(jcase(&dg, &lab, all, 0, 2, what, &pf, &r));
        }
    }
    println!("pyws: auditor accepted both epochs with the server's digest={} | position k = {} is listed under the seal tag of block 0 of the label | Rust: the server's walk can produce a proof={} ; skeleton proofs accepted by the Rust verifier={:?}", ok, k, !rust_none, rust_acc);
    let out = format!("{{\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"q\":{},\"deg\":{},\"tb\":{},\"logb\":{},\"max_blocks_log\":{},\"k\":{},\"lh\":\"{}\",\"v31\":\"{}\",\"owner\":\"{}\",\"attacker\":\"{}\",\"cases\":[\n{}\n]}}\n", p.rho, p.a, p.j0, p.g, p.b, p.q, crate::gf::DEG, tb, logb, MAX_BLOCKS_LOG.load(Relaxed), k, crate::hx(&lh),
        v31.iter().map(|b| format!("{:02x}", b)).collect::<String>(), crate::hx(&value_hash(b"owner-key")), crate::hx(&value_hash(b"attacker-key")), cases.join(",\n"));
    std::fs::write(&file, out).expect("write"); println!("pyws: wrote {}", file);
}
