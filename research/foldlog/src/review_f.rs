//! Review F: experiments of the independent reviewer of section 3.8 (merged commitments, shared query positions, quiet epochs).
//! Private copy.  Every experiment is one command: `foldlog reviewf NAME [ARGS]`.
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::dict::{self, Audit, Dict, Digest, Path, Span, Transition};
use crate::fri::{self, Params};
use crate::gf::{self, E};
use crate::ledger;
use crate::merge::{self, MergeProof, TabPub};
use crate::merkle::{self, H};
use crate::table::{self, Entry, Kind, Table};
use std::sync::atomic::Ordering::Relaxed;

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0.wrapping_mul(0x2545F4914F6CDD1D) >> 8 }
    pub fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}

// ---------------------------------------------------------------------------------------------------------------- JSON (same layout as `auditexport`)
pub fn je(e: &E) -> String { format!("{:?}", e.0) }
pub fn jes(v: &[E]) -> String { format!("[{}]", v.iter().map(je).collect::<Vec<_>>().join(",")) }
pub fn jhs(v: &[H]) -> String { format!("[{}]", v.iter().map(|h| format!("\"{}\"", crate::hx(h))).collect::<Vec<_>>().join(",")) }
pub fn jmerge(m: &MergeProof) -> String {
    format!("{{\"tabs\":[{}],\"aux_root\":\"{}\",\"q_root\":\"{}\",\"groots\":{},\"fin\":{},\"queries\":[{}]}}",
        m.tabs.iter().map(|t| format!("{{\"ev_main\":{},\"ev_w\":{},\"ev_q\":{},\"w0\":{},\"mult_root\":{},\"mult_pin\":{},\"ev_m\":{}}}", jes(&t.ev_main), jes(&t.ev_w), je(&t.ev_q), je(&t.w0),
            t.mult_root.map(|h| format!("\"{}\"", crate::hx(&h))).unwrap_or("null".into()), t.mult_pin.map(|e| je(&e)).unwrap_or("null".into()), jes(&t.ev_m))).collect::<Vec<_>>().join(","),
        crate::hx(&m.aux_root), crate::hx(&m.q_root), jhs(&m.groots), jes(&m.fin),
        m.queries.iter().map(|q| format!("{{\"pa\":{},\"pq\":{},\"ops\":[{}],\"rows\":[{}]}}", jhs(&q.pa), jhs(&q.pq), q.ops.iter().map(|(c, pt)| format!("{{\"coset\":{},\"path\":{}}}", jes(c), jhs(pt))).collect::<Vec<_>>().join(","),
            q.rows.iter().map(|rs| format!("[{}]", rs.iter().map(|r| format!("{{\"main\":{:?},\"pm\":{},\"aux\":{:?},\"q\":{:?},\"mult\":{:?},\"pmu\":{}}}", r.main, jhs(&r.pm), r.aux, r.q, r.mult, jhs(&r.pmu))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","))
}
pub fn jtrans(t: &Transition) -> String {
    format!("{{\"target\":{},\"batch_logn\":{},\"batch_root\":\"{}\",\"batch_pin\":{},\"merge\":{},\"audit\":{{\"start\":{},\"full\":{},\"paths\":[{}]}}}}", t.target, t.batch_logn, crate::hx(&t.batch_root), je(&t.batch_pin), jmerge(&t.merge),
        t.audit.start, t.audit.full, t.audit.paths.iter().map(|p| crate::jpath(p)).collect::<Vec<_>>().join(","))
}
pub fn jold(o: Option<&Digest>) -> String { o.map(|d| crate::jdigest(d)).unwrap_or("null".into()) }
pub fn jcase(kind: &str, limbs: usize, g: usize, what: &str, old: Option<&Digest>, new: &Digest, t: &Transition, ext: Option<&[Entry]>, rust: &str) -> String {
    let jx = match ext { None => "null".to_string(), Some(es) => format!("[{}]", es.iter().map(|e| if limbs == 1 { format!("[{},{},{},{},{}]", e.addr, e.lh[0], e.vh[0], e.epoch, e.seq) } else { format!("[{},{},{},{},{},{},{},{},{},{},{}]", e.addr, e.lh[0], e.lh[1], e.lh[2], e.lh[3], e.vh[0], e.vh[1], e.vh[2], e.vh[3], e.epoch, e.seq) }).collect::<Vec<_>>().join(",")) };
    format!("{{\"kind\":\"{}\",\"limbs\":{},\"g\":{},\"what\":\"{}\",\"old\":{},\"new\":{},\"t\":{},\"ext\":{},\"rust\":{}}}", kind, limbs, g, what, jold(old), crate::jdigest(new), jtrans(t), jx, rust)
}
pub fn write_cases(file: &str, p: &Params, cases: &[String]) {
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"cases\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, cases.join(",\n"));
    std::fs::write(file, out).expect("write");
}
pub fn copy_t(t: &Transition) -> Transition { Transition { target: t.target, batch_logn: t.batch_logn, batch_root: t.batch_root, batch_pin: t.batch_pin, merge: t.merge.clone(), audit: Audit { start: t.audit.start, full: t.audit.full, paths: t.audit.paths.clone(), multi_bytes: t.audit.multi_bytes } } }
pub fn mk(tag: &str, ep: usize, n: usize) -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("{}{}-{}", tag, ep, k).into_bytes(), format!("v{}", ep).into_bytes())).collect() }

/// A second proof of the transition `before` -> `after` (the honest prover's own states) with a chosen target level, audit start and
/// audit kind: what a server could send instead of the proof `Dict::append` makes.  Uses only public prover functions.
pub fn reprove(p: &Params, before: &Dict, after: &Dict, items: &[(Vec<u8>, Vec<u8>)], target: usize, start: usize, full: bool) -> Transition {
    let epoch = before.epoch + 1;
    let es: Vec<Entry> = items.iter().enumerate().map(|(k, (l, v))| Entry::new(l, v, epoch, before.seq + 1 + k as u64)).collect();
    let batch = crate::batch_table(p, epoch, &es);
    // what the merge proof absorbs before its positions are drawn: the statement (both digests and the end state of the new chain)
    let old_dg = if before.top().is_some() { Some(before.digest()) } else { None };
    let bind = dict::statement(dict::ST_TRANSITION, old_dg.as_ref(), &after.digest(), Some(&after.chain.as_ref().unwrap().end.st));
    let mut tabs: Vec<(&Table, bool)> = vec![(&batch, false)];
    for i in 0..=target { if let Some(t) = &before.levels[i] { tabs.push((&**t, false)); } if let Some(t) = &after.levels[i] { tabs.push((&**t, true)); } }
    let (pf, _ok) = merge::prove(p, &tabs, 0, true, 0, None, None, Some(&bind));
    let audit = after.audit_shared(start, full, Some((&pf.us[..], target)));
    Transition { target, batch_logn: batch.logn, batch_root: batch.root(), batch_pin: batch.pin, merge: pf, audit }
}

pub fn run(a: &[String]) {
    let rest = if a.is_empty() { &a[..] } else { &a[1..] };
    match a.first().map(|s| s.as_str()).unwrap_or("") {
        "quietpy" => quietpy(rest),
        "altproof" => altproof(rest),
        "sweep" => sweep(rest),
        "lsweep" => lsweep(rest),
        "structfuzz" => structfuzz(rest),
        "cutkept" => cutkept(),
        "mmcs" => mmcs(rest),
        "batchsize" => batchsize(rest),
        "twoepoch" => twoepoch(rest),
        "bases" => bases(rest),
        "spans" => spans(rest),
        "badparams" => badparams(),
        other => println!("unknown reviewf command {:?}", other),
    }
}

// ---------------------------------------------------------------------------------------------------------------- 1. honest quiet epochs for verify_audit.py
/// Honest transitions (suffix and full audits) of a run with epochs without updates, with the Rust verdicts, in the layout of
/// `auditexport`.  usage: reviewf quietpy FILE [Q]
pub fn quietpy(a: &[String]) {
    let q: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(4);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let sizes = [0usize, 0, 40, 0, 40, 40, 0, 0, 5, 0, 40, 3, 0, 40, 0, 0];
    let mut cases = Vec::new(); let (mut n, mut acc) = (0usize, 0usize);
    for suffix in [true, false] {
        let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
        for (ep, sz) in sizes.iter().enumerate() {
            let t = d.append(&mk("qp", ep, *sz), suffix); let dg = d.digest(); let (m, c) = dict::verify_parts(&p, prev.as_ref(), &dg, &t); n += 1; acc += (m && c) as usize;
            let what = format!("honest: epoch {} with {} updates, {} audit requested; target {} level-0 table in the new digest: {}", ep + 1, sz, if suffix { "suffix" } else { "full" }, t.target, dg.roots[0].is_some());
            cases.push(jcase("transition", 4, p.g, &what, prev.as_ref(), &dg, &t, None, &format!("[{},{}]", m, c)));
            prev = Some(dg);
        }
    }
    write_cases(&a[0], &p, &cases);
    println!("quietpy: wrote {}: {} honest transitions, {} accepted by the Rust verifier", a[0], n, acc);
}

// ---------------------------------------------------------------------------------------------------------------- 2. other proofs of one transition
/// For honest transitions: the same pair of digests proved again with (a) another audit start / audit kind, (b) another target level.
/// usage: reviewf altproof FILE [Q]
pub fn altproof(a: &[String]) {
    let q: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(4);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut cases = Vec::new();
    let (mut tried_a, mut acc_a, mut tried_t, mut acc_t) = (0usize, 0usize, 0usize, 0usize); let mut shown = 0;
    for ep in 0..14 {
        let items = mk("ap", ep, if ep % 5 == 4 { 6 } else if ep % 5 == 2 { 0 } else { 45 });
        let before = d.clone(); let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
        let top = dg.top().unwrap(); let honest = (t.target, t.audit.start, t.audit.full);
        let honest_bytes = t.bytes();
        // (a) the canonical target, every other audit
        for start in 0..=top { for full in [false, true] {
            if (t.target, start, full) == honest { continue; }
            if full && start != top { continue; }
            if !full && (start < t.target + 1 || before.top() != Some(top)) { continue; }
            let t2 = reprove(&p, &before, &d, &items, t.target, start, full); let (m, c) = dict::verify_parts(&p, prev.as_ref(), &dg, &t2); tried_a += 1; acc_a += (m && c) as usize;
            if m && c && shown < 6 { shown += 1; println!("altproof: epoch {}: honest proof (target {}, start {}, full {}, {} bytes) and a second accepted proof of the same transition (target {}, start {}, full {}, {} bytes)", ep + 1, honest.0, honest.1, honest.2, honest_bytes, t2.target, t2.audit.start, t2.audit.full, t2.bytes()); }
            cases.push(jcase("transition", 4, p.g, &format!("same transition, audit start {} full {} instead of start {} full {}", start, full, honest.1, honest.2), prev.as_ref(), &dg, &t2, None, &format!("[{},{}]", m, c)));
        } }
        // (b) every other target level, with the audit the honest prover would choose for it
        for target in 0..p.g {
            if target == t.target { continue; }
            let (start, full) = if before.top() == Some(top) && target < top { (target + 1, false) } else { (top, true) };
            let t2 = reprove(&p, &before, &d, &items, target, start, full); let (m, c) = dict::verify_parts(&p, prev.as_ref(), &dg, &t2); tried_t += 1; acc_t += (m && c) as usize;
            cases.push(jcase("transition", 4, p.g, &format!("same transition, target {} instead of {} (levels {}..={} are unchanged: {})", target, t.target, t.target + 1, target, target > t.target && (t.target + 1..=target).all(|i| prev.as_ref().and_then(|o| o.roots[i]) == dg.roots[i])), prev.as_ref(), &dg, &t2, None, &format!("[{},{}]", m, c)));
        }
        prev = Some(dg);
    }
    write_cases(&a[0], &p, &cases);
    println!("altproof: other audits of the same transition with the canonical target: tried={} accepted by Rust={} | other target levels: tried={} accepted by Rust={} | wrote {}", tried_a, acc_a, tried_t, acc_t, a[0]);
}

// ---------------------------------------------------------------------------------------------------------------- 3. honest operations under many parameters (G4)
fn panic_msg(e: &Box<dyn std::any::Any + Send>) -> String { e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned()).unwrap_or("?".into()) }
/// source location of the last panic (set by `quiet_hook`)
pub static LAST_PANIC_AT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
fn quiet_hook() { std::panic::set_hook(Box::new(|info| { let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or("?".into()); if let Ok(mut g) = LAST_PANIC_AT.lock() { *g = loc; } })); }
fn last_at() -> String { LAST_PANIC_AT.lock().map(|g| g.clone()).unwrap_or_default() }
fn short(s: &str) -> String { s.chars().take(70).collect() }

/// Honest dictionary runs: random parameters, random batch sizes (many of them 0, 1, 2), repeated labels, `flat`, `keep_empty`,
/// suffix or full audits, incremental or full chain rebuilds.  Every transition must be accepted and every lookup must be right.
/// usage: reviewf sweep SEEDS [EPOCHS] [SEED0]
pub fn sweep(a: &[String]) {
    use std::collections::{BTreeMap, HashMap};
    let seeds: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(50); let epochs: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(14); let seed0: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    std::panic::set_hook(Box::new(|_| {}));
    let (mut runs, mut trans, mut rej, mut lk, mut lkbad, mut quiet) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut bad: Vec<String> = Vec::new(); let mut panics: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for s in 0..seeds {
        let mut rng = Rng(0x9E3779B97F4A7C15u64.wrapping_mul(seed0 + s as u64) | 1);
        let big = a.get(3).map(|s| s == "big").unwrap_or(false);
        let (rho, ar, j0, g, b, q) = if big { (1 + rng.below(3), 1 + rng.below(2), 2 + rng.below(2), 3 + rng.below(4), [2usize, 4, 4, 8][rng.below(4)], 1 + rng.below(3)) } else { (1 + rng.below(3), 1 + rng.below(3), rng.below(4), 1 + rng.below(5), [1usize, 2, 4, 4][rng.below(4)], 1 + rng.below(3)) };
        let p = Params { rho, a: ar, j0, g, q, b };
        if p.dlog(g - 1) > 13 { continue; }
        let flat = rng.below(6) == 0; let keep_empty = rng.below(5) == 0; let incremental = rng.below(4) != 0; let suffix = rng.below(4) != 0; let rev = rng.below(8) == 0;
        let desc = format!("seed {} {:?} flat={} keep_empty={} incremental={} suffix={} rev_place={}", seed0 + s as u64, p, flat, keep_empty, incremental, suffix, rev);
        runs += 1;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut d = Dict::new(p); d.flat = flat; d.keep_empty = keep_empty; d.incremental = incremental; d.rev_place = rev;
            let mut prev: Option<Digest> = None; let mut truth: HashMap<Vec<u8>, Vec<u64>> = HashMap::new(); let mut labels: Vec<Vec<u8>> = Vec::new();
            let capacity = d.cap(g - 1); let mut out = (0usize, 0usize, 0usize, 0usize, 0usize, None::<String>);
            for ep in 1..=epochs {
                let room = capacity.saturating_sub(d.count());
                let n = (match rng.below(10) { 0..=2 => 0, 3 => 1, 4 => 2, 5 => room / 2, 6 => 3, _ => rng.below(room.min(60) + 1) }).min(room);
                let mut items = Vec::new();
                for k in 0..n { let l = if !labels.is_empty() && rng.below(4) == 0 { labels[rng.below(labels.len())].clone() } else { let l = format!("s{}-{}-{}", s, ep, k).into_bytes(); labels.push(l.clone()); l };
                    items.push((l, format!("v{}", ep).into_bytes())); }
                let t = d.append(&items, suffix); let dg = d.digest(); out.0 += 1; if n == 0 { out.4 += 1; }
                for (l, _) in &items { truth.entry(l.clone()).or_default().push(ep as u64); }
                if !dict::verify_transition(&p, prev.as_ref(), &dg, &t) { out.1 += 1; if out.5.is_none() { out.5 = Some(format!("epoch {} ({} updates, target {}, audit start {} full {}): honest transition REJECTED", ep, n, t.target, t.audit.start, t.audit.full)); } }
                for _ in 0..6 { let l = if labels.is_empty() || rng.below(5) == 0 { format!("absent{}", rng.next()).into_bytes() } else { labels[rng.below(labels.len())].clone() };
                    let want = truth.get(&l).cloned().unwrap_or_default(); let got = dict::verify_lookup(&p, &dg, &l, &d.lookup(&l)).map(|h| h.iter().map(|x| x.epoch).collect::<Vec<_>>());
                    out.2 += 1; if got != Some(want.clone()) { out.3 += 1; if out.5.is_none() { out.5 = Some(format!("epoch {}: lookup gives {:?}, expected {:?}", ep, got, want)); } } }
                prev = Some(dg);
            }
            out
        }));
        match res {
            Ok((t, r, l, lb, qe, first)) => { trans += t; rej += r; lk += l; lkbad += lb; quiet += qe; if let Some(f) = first { if bad.len() < 12 { bad.push(format!("{} | {}", desc, f)); } } }
            Err(e) => { let m = short(&panic_msg(&e)); let ent = panics.entry(m).or_insert((0, desc.clone())); ent.0 += 1; }
        }
    }
    let _ = std::panic::take_hook();
    let ranges = if a.get(3).map(|s| s == "big").unwrap_or(false) { "rho 1..3, a 1..2, j0 2..3, g 3..6, b 2/4/8, q 1..3" } else { "rho 1..3, a 1..3, j0 0..3, g 1..5, b 1/2/4, q 1..3" };
    println!("sweep: {} honest dictionary runs with random parameters ({}), up to {} epochs each: transitions={} (without updates: {}) rejected by the auditor={} | lookups={} wrong={}", runs, ranges, epochs, trans, quiet, rej, lk, lkbad);
    for b in &bad { println!("sweep: FAILURE {}", b); }
    // "dictionary full" is the prover's own capacity assert (more entries than the tables of these tiny parameters hold): a limit of the
    // prototype that the write-up documents, not a failure of a verifier; any other message is reported as a panic
    for (m, (n, first)) in &panics { if m.contains("dictionary full") { println!("sweep: in {} further runs the honest prover stopped at its capacity assert {:?} (tables too small for the run; documented limit); first: {}", n, m, first); } else { println!("sweep: honest prover panicked in {} runs with {:?}; first: {}", n, m, first); } }
}

/// Honest ledger runs: random parameters, flush thresholds, lags, bucket counts; labels updated many times; optionally a share of the
/// labels ground onto one index address.  Every epoch message must be accepted with the server's digest; histories must be complete.
/// usage: reviewf lsweep SEEDS [EPOCHS] [SEED0]
pub fn lsweep(a: &[String]) {
    use crate::ledger::*; use std::collections::{BTreeMap, HashMap};
    table::LIMBS.store(1, Relaxed);
    let seeds: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(40); let epochs: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(30); let seed0: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    std::panic::set_hook(Box::new(|_| {}));
    let (mut runs, mut eps, mut rej, mut differ, mut flushes, mut noflush, mut lk, mut lkbad, mut keptsum) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut bad: Vec<String> = Vec::new(); let mut panics: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for s in 0..seeds {
        let mut rng = Rng(0xD1B54A32D192ED03u64.wrapping_mul(seed0 + s as u64) | 1);
        let rho = 1 + rng.below(3); let ar = 1 + rng.below(3); let j0 = rng.below(4); let g = 2 + rng.below(5); let b = [2usize, 3, 4, 4][rng.below(4)]; let q = 1 + rng.below(3);
        let p = Params { rho, a: ar, j0, g, q, b };
        if p.dlog(g - 1) > 13 || p.j(g - 1) < 8 { continue; }
        let tb = [33usize, 62, 33 + rng.below(30)][rng.below(3)]; let logb = rng.below(6); let m = [0usize, 1, 2, 3, 5, 10, 30, 80][rng.below(8)]; let lag = rng.below(4) as u64;
        let collide = rng.below(3); let cbits = [j0, p.j(1.min(g - 1)), p.j(g - 1)][rng.below(3)];
        let desc = format!("seed {} {:?} tb={} logb={} m={} lag={} colliding labels: {} (low {} address bits)", seed0 + s as u64, p, tb, logb, m, lag, collide == 0, cbits);
        runs += 1;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb);
            let mut truth: HashMap<Vec<u8>, Vec<(u64, Vec<u8>)>> = HashMap::new(); let mut labels: Vec<Vec<u8>> = Vec::new(); let mut fresh = 0u64;
            let mask = (1u64 << cbits) - 1; let ctarget = tag_of(&label_hash(format!("ct{}", s).as_bytes()), tb) & mask;
            let mut out = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, None::<String>);
            for ep in 1..=epochs as u64 {
                let cap = max_pending(logb); let room = cap.saturating_sub(aud.list.len());
                let n = (match rng.below(8) { 0 => 0, 1 => 1, 2 => 2, _ => rng.below(25) }).min(room);
                if srv.mmr.size() + n > srv.index.cap(g - 1) / 2 { break; }                              // stay well below the capacity of the index
                let mut items = Vec::new();
                for _ in 0..n {
                    let l = if !labels.is_empty() && rng.below(3) == 0 { labels[rng.below(labels.len())].clone() } else {
                        let mut l; loop { fresh += 1; l = format!("L{}-{}", s, fresh).into_bytes(); if !(collide == 0 && rng.below(3) != 0) || tag_of(&label_hash(&l), tb) & mask == ctarget { break; } }
                        labels.push(l.clone()); l };
                    items.push((l, format!("v{}-{}", ep, rng.next()).into_bytes()));
                }
                let pend_before = srv.list.len(); let due = srv.job.map(|j| ep >= j.0).unwrap_or(false) || (srv.job.is_none() && pend_before + n >= m.saturating_add(srv.stuck) && lag == 0);
                let msg = srv.append(&items); out.0 += 1;
                for (l, v) in &items { truth.entry(l.clone()).or_default().push((ep, v.clone())); }
                if msg.flush.is_some() { out.3 += 1; out.7 += msg.kept.len(); } else if due { out.4 += 1; }
                match aud.step(&msg).map(|d| d.same(&srv.digest())) {
                    None => { out.1 += 1; if out.8.is_none() { out.8 = Some(format!("epoch {}: honest message REJECTED (flush={} cut={} kept={} pending before={} new tags={})", ep, msg.flush.is_some(), msg.cut, msg.kept.len(), pend_before, n)); } return out; }
                    Some(false) => { out.2 += 1; if out.8.is_none() { out.8 = Some(format!("epoch {}: accepted but the auditor's digest differs from the server's", ep)); } return out; }
                    Some(true) => {}
                }
                let dg = srv.digest();
                for _ in 0..4 { if labels.is_empty() { break; } let l = labels[rng.below(labels.len())].clone();
                    let hist: Vec<(u64, [u8; 32])> = truth.get(&l).map(|v| v.iter().rev().map(|(e, x)| (*e, value_hash(x))).collect()).unwrap_or_default();
                    let got = verify_lookup(&p, tb, logb, &dg, &l, &srv.lookup(&l, true), true).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>());
                    out.5 += 1; if got != Some(hist) { out.6 += 1; if out.8.is_none() { out.8 = Some(format!("epoch {}: history of a label wrong or rejected (accepted: {})", ep, got.is_some())); } } }
            }
            out
        }));
        match res {
            Ok((e, r, df, fl, nf, l, lb, ks, first)) => { eps += e; rej += r; differ += df; flushes += fl; noflush += nf; lk += l; lkbad += lb; keptsum += ks; if let Some(f) = first { if bad.len() < 12 { bad.push(format!("{} | {}", desc, f)); } } }
            Err(e) => { let msg = short(&panic_msg(&e)); let ent = panics.entry(msg).or_insert((0, desc.clone())); ent.0 += 1; }
        }
    }
    let _ = std::panic::take_hook();
    println!("lsweep: {} honest ledger runs with random parameters, up to {} epochs each: epochs={} rejected by the auditor={} digests differ={} | flushes published={} (tags left pending by them: {}) flush attempts that placed nothing={} | history lookups={} wrong={}", runs, epochs, eps, rej, differ, flushes, keptsum, noflush, lk, lkbad);
    for b in &bad { println!("lsweep: FAILURE {}", b); }
    for (m, (n, first)) in &panics { println!("lsweep: honest server panicked in {} runs with {:?}; first: {}", n, m, first); }
    table::LIMBS.store(4, Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------- 4. structural mutations (G6, G3, G5)
fn vop<T: Clone>(rng: &mut Rng, v: &mut Vec<T>, dflt: T) -> &'static str {
    match rng.below(6) {
        0 => { v.pop(); "one element removed from the end" }
        1 => { v.push(dflt); "a default element appended" }
        2 => { if let Some(x) = v.last().cloned() { v.push(x); } "last element repeated" }
        3 => { v.clear(); "emptied" }
        4 => { if !v.is_empty() { v.remove(0); } "first element removed" }
        _ => { let n = v.len() / 2; v.truncate(n); "cut to half" }
    }
}
fn weird(rng: &mut Rng, g: usize) -> usize { let c = [0usize, 1, 2, 3, g.wrapping_sub(1), g, g + 1, 31, 32, 33, 63, 64, 65, 255, 256, 1 << 20, 1 << 40, usize::MAX, usize::MAX - 1, usize::MAX / 2]; c[rng.below(c.len())] }
fn mut_digest(rng: &mut Rng, d: &mut Digest) -> String {
    match rng.below(9) {
        0 => format!("roots: {}", vop(rng, &mut d.roots, None)),
        1 => format!("pins: {}", vop(rng, &mut d.pins, None)),
        2 => format!("groots: {}", vop(rng, &mut d.groots, [0u8; 32])),
        3 => format!("lpins: {}", vop(rng, &mut d.lpins, E::ZERO)),
        4 => format!("fin: {}", vop(rng, &mut d.fin, E::ZERO)),
        5 => { if d.roots.is_empty() { return "nothing".into(); } let i = rng.below(d.roots.len()); d.roots[i] = match d.roots[i] { Some(_) => None, None => Some([3u8; 32]) }; format!("roots[{}] switched between present and absent", i) }
        6 => { if d.pins.is_empty() { return "nothing".into(); } let i = rng.below(d.pins.len()); d.pins[i] = match d.pins[i] { Some(_) => None, None => Some(E::ONE) }; format!("pins[{}] switched between present and absent", i) }
        7 => { d.epoch = [0u64, 1, u64::MAX, u64::MAX - 1, d.epoch.wrapping_add(1), d.epoch.wrapping_sub(1)][rng.below(6)]; "epoch set to an extreme or neighbouring value".into() }
        _ => { let r = d.roots.clone(); let n = r.len(); let np = d.pins.len(); if n >= 2 && np >= 2 { d.roots.swap(0, n - 1); d.pins.swap(0, np - 1); } "first and last level exchanged".into() }
    }
}
fn mut_merge(rng: &mut Rng, m: &mut MergeProof) -> String {
    let nq = m.queries.len(); let nt = m.tabs.len();
    match rng.below(16) {
        0 => format!("merge.tabs: {}", vop(rng, &mut m.tabs, merge::TabProof { ev_main: vec![], ev_w: vec![], ev_q: E::ZERO, w0: E::ZERO, mult_root: None, mult_pin: None, ev_m: vec![] })),
        1 => { if nt == 0 { return "nothing".into(); } let n = rng.below(nt); format!("merge.tabs[{}].ev_main: {}", n, vop(rng, &mut m.tabs[n].ev_main, E::ZERO)) }
        2 => { if nt == 0 { return "nothing".into(); } let n = rng.below(nt); format!("merge.tabs[{}].ev_w: {}", n, vop(rng, &mut m.tabs[n].ev_w, E::ZERO)) }
        3 => { if nt == 0 { return "nothing".into(); } let n = rng.below(nt); format!("merge.tabs[{}].ev_m: {}", n, vop(rng, &mut m.tabs[n].ev_m, E::ZERO)) }
        4 => { if nt == 0 { return "nothing".into(); } let n = rng.below(nt); if rng.below(2) == 0 { m.tabs[n].mult_root = Some([1u8; 32]); } else { m.tabs[n].mult_pin = Some(E::ZERO); } format!("merge.tabs[{}]: a multiplicity field set", n) }
        5 => format!("merge.groots: {}", vop(rng, &mut m.groots, [0u8; 32])),
        6 => format!("merge.fin: {}", vop(rng, &mut m.fin, E::ZERO)),
        7 => format!("merge.queries: {}", vop(rng, &mut m.queries, merge::Query { ops: vec![], rows: vec![], pa: vec![], pq: vec![] })),
        8 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); format!("merge.queries[{}].rows: {}", n, vop(rng, &mut m.queries[n].rows, vec![])) }
        9 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); let nl = m.queries[n].rows.len(); if nl == 0 { return "nothing".into(); } let l = rng.below(nl);
               format!("merge.queries[{}].rows[{}]: {}", n, l, vop(rng, &mut m.queries[n].rows[l], merge::RowOpen { main: vec![], pm: vec![], aux: vec![], q: vec![], mult: vec![], pmu: vec![] })) }
        10 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); let nl = m.queries[n].rows.len(); if nl == 0 { return "nothing".into(); } let l = rng.below(nl); let nr = m.queries[n].rows[l].len(); if nr == 0 { return "nothing".into(); } let r = rng.below(nr);
                let x = &mut m.queries[n].rows[l][r];
                match rng.below(6) { 0 => format!("row.main: {}", vop(rng, &mut x.main, 0)), 1 => format!("row.aux: {}", vop(rng, &mut x.aux, 0)), 2 => format!("row.q: {}", vop(rng, &mut x.q, 0)), 3 => format!("row.mult: {}", vop(rng, &mut x.mult, 0)),
                                     4 => format!("row.pm: {}", vop(rng, &mut x.pm, [0u8; 32])), _ => format!("row.pmu: {}", vop(rng, &mut x.pmu, [0u8; 32])) } }
        11 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); if rng.below(2) == 0 { format!("merge.queries[{}].pa: {}", n, vop(rng, &mut m.queries[n].pa, [0u8; 32])) } else { format!("merge.queries[{}].pq: {}", n, vop(rng, &mut m.queries[n].pq, [0u8; 32])) } }
        12 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); format!("merge.queries[{}].ops: {}", n, vop(rng, &mut m.queries[n].ops, (vec![], vec![]))) }
        13 => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); let no = m.queries[n].ops.len(); if no == 0 { return "nothing".into(); } let l = rng.below(no);
                if rng.below(2) == 0 { format!("merge coset: {}", vop(rng, &mut m.queries[n].ops[l].0, E::ZERO)) } else { format!("merge coset path: {}", vop(rng, &mut m.queries[n].ops[l].1, [0u8; 32])) } }
        14 => { if nq < 2 { return "nothing".into(); } let (x, y) = (rng.below(nq), rng.below(nq)); if x == y { return "nothing".into(); } let r = m.queries[y].rows.clone(); m.queries[x].rows = r; "rows of one query copied into another".into() }
        _ => { if nq == 0 { return "nothing".into(); } let n = rng.below(nq); m.queries[n].rows.reverse(); "order of the size classes in one query reversed".into() }
    }
}
fn mut_audit(rng: &mut Rng, g: usize, a: &mut Audit, donor: Option<(Vec<u64>, Vec<H>)>) -> String {
    let np = a.paths.len();
    match rng.below(10) {
        0 => { a.start = weird(rng, g); "audit.start set to an extreme value".into() }
        1 => { a.full = !a.full; "audit kind flipped".into() }
        2 => format!("audit.paths: {}", vop(rng, &mut a.paths, Path { ops: vec![], rows: vec![] })),
        3 => { if np == 0 { return "nothing".into(); } let n = rng.below(np); format!("audit path ops: {}", vop(rng, &mut a.paths[n].ops, (vec![], vec![]))) }
        4 => { if np == 0 { return "nothing".into(); } let n = rng.below(np); format!("audit path rows: {}", vop(rng, &mut a.paths[n].rows, None)) }
        5 => { if np == 0 { return "nothing".into(); } let n = rng.below(np); let nr = a.paths[n].rows.len(); if nr == 0 { return "nothing".into(); } let i = rng.below(nr);
               a.paths[n].rows[i] = match a.paths[n].rows[i] { Some(_) => None, None => Some(donor.unwrap_or((vec![0u64; 3], vec![[0u8; 32]; 2]))) }; format!("audit row {} switched between present and absent", i) }
        6 => { if np == 0 { return "nothing".into(); } let n = rng.below(np); let nr = a.paths[n].rows.len(); if nr == 0 { return "nothing".into(); } let i = rng.below(nr);
               match a.paths[n].rows[i].as_mut() { Some(r) => { if rng.below(2) == 0 { format!("audit row values: {}", vop(rng, &mut r.0, 0)) } else { format!("audit row path: {}", vop(rng, &mut r.1, [0u8; 32])) } } None => "nothing".into() } }
        7 => { if np == 0 { return "nothing".into(); } let n = rng.below(np); let no = a.paths[n].ops.len(); if no == 0 { return "nothing".into(); } let l = rng.below(no);
               if rng.below(2) == 0 { format!("audit coset: {}", vop(rng, &mut a.paths[n].ops[l].0, E::ZERO)) } else { format!("audit coset path: {}", vop(rng, &mut a.paths[n].ops[l].1, [0u8; 32])) } }
        8 => { if np < 2 { return "nothing".into(); } a.paths.swap(0, np - 1); "two audit paths exchanged".into() }
        _ => { if np == 0 { return "nothing".into(); } let n = rng.below(np); a.paths[n].rows.reverse(); "rows of an audit path reversed".into() }
    }
}
fn mut_case(rng: &mut Rng, p: &Params, old: &mut Option<Digest>, new: &mut Digest, t: &mut Transition, ext: &mut Option<Vec<Entry>>) -> String {
    match rng.below(20) {
        0 => { t.target = weird(rng, p.g); format!("target set to {}", t.target) }
        1 => { t.batch_logn = weird(rng, p.g); format!("batch_logn set to {}", t.batch_logn) }
        2 | 3 => format!("new digest: {}", mut_digest(rng, new)),
        4 | 5 => match old.as_mut() { Some(o) => format!("old digest: {}", mut_digest(rng, o)), None => { *old = Some(new.clone()); "old digest: absent replaced by a copy of the new one".into() } },
        6 => { if old.is_some() && rng.below(2) == 0 { *old = None; "old digest removed".into() } else if let Some(o) = old.as_mut() { std::mem::swap(o, new); "old and new digest exchanged".into() } else { "nothing".into() } }
        7..=11 => mut_merge(rng, &mut t.merge),
        12..=16 => { let donor = t.merge.queries.first().and_then(|q| q.rows.iter().flatten().last()).map(|r| (r.main.clone(), r.pm.clone())); mut_audit(rng, p.g, &mut t.audit, donor) }
        17 => match ext.as_mut() { Some(es) => format!("verifier's entries: {}", vop(rng, es, Entry { addr: 0, lh: [0; 4], vh: [0; 4], epoch: 0, seq: 0 })), None => "nothing".into() },
        18 => { t.batch_root = [5u8; 32]; "batch_root set".into() }
        _ => { t.batch_pin = E([gf::P - 1, 0, 1]); "batch_pin set".into() }
    }
}
struct Base { p: Params, limbs: usize, old: Option<Digest>, new: Digest, t: Transition, ext: Option<Vec<Entry>>, name: String }
fn bases_dict(q: usize) -> Vec<Base> {
    table::LIMBS.store(4, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 }; let mut out = Vec::new();
    for suffix in [true, false] {
        let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
        for ep in 0..12 {
            let t = d.append(&mk("sf", ep, if ep % 5 == 4 { 6 } else if ep % 5 == 2 { 0 } else { 45 }), suffix); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
            if [0usize, 2, 3, 4, 7, 9, 11].contains(&ep) { out.push(Base { p, limbs: 4, old: prev.clone(), new: dg.clone(), name: format!("dictionary epoch {} ({} audit, target {})", ep + 1, if t.audit.full { "full" } else { "suffix" }, t.target), t, ext: None }); }
            prev = Some(dg);
        }
    }
    out
}
fn bases_flush(q: usize) -> Vec<Base> {
    use crate::ledger::*;
    table::LIMBS.store(1, Relaxed);
    let p2 = Params { rho: 3, a: 2, j0: 3, g: 6, q, b: 4 }; let (tb, m, logb) = (40usize, 70usize, 4usize); let mut out = Vec::new();
    let mut srv = Ledger::new(p2, tb, m, logb); let mut aud = Auditor::new(p2, tb, logb);
    for ep in 0..40 {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..25).map(|k| (format!("sfl-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        let mut msg = srv.append(&items);
        if let Some((t, nd)) = &msg.flush { if out.len() < 4 {
            let tags = ef_decode(&msg.tags, tb).unwrap(); let keep: std::collections::HashSet<u64> = msg.kept.iter().cloned().collect();
            let its: Vec<(u64, u64, u64)> = tags.iter().enumerate().map(|(k, tg)| (*tg, (aud.size + k) as u64, aud.epoch + 1)).collect();
            let ext: Vec<Entry> = aud.list.iter().chain(its.iter()).filter(|x| x.1 < msg.cut && !keep.contains(&x.1)).map(cell).collect();
            assert!(dict::verify_flush(&p2, aud.index.as_ref(), nd, &ext, t));
            out.push(Base { p: p2, limbs: 1, old: aud.index.clone(), new: nd.clone(), t: copy_t(t), ext: Some(ext), name: format!("ledger flush number {} ({} audit, target {})", out.len() + 1, if t.audit.full { "full" } else { "suffix" }, t.target) });
        } }
        assert!(aud.step(&msg).is_some()); msg.flush = None;
    }
    out
}
/// Random structural mutations (lengths, missing and extra elements, extreme field values) of accepted transitions and flushes and of
/// the digests around them.  The Rust verifiers must not panic; whatever they still accept is listed; a sample is written, with the
/// Rust verdicts, for verify_audit.py.  usage: reviewf structfuzz TRIALS [FILE|-] [EXPORT_EVERY] [SEED] [Q]
pub fn structfuzz(a: &[String]) {
    use std::collections::BTreeMap;
    let trials: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(20000); let file = a.get(1).cloned().unwrap_or("-".into()); let every: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(40);
    let seed: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1); let q: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(3);
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let (mut tried, mut panics, mut accepted, mut exported) = (0usize, 0usize, 0usize, 0usize);
    let mut pan: BTreeMap<String, (usize, String)> = BTreeMap::new(); let mut acc: BTreeMap<String, usize> = BTreeMap::new(); let mut cases: Vec<String> = Vec::new(); let mut pdict = None;
    for phase in 0..2 {
        let bases = if phase == 0 { bases_dict(q) } else { bases_flush(q) };
        if phase == 0 { pdict = Some(bases[0].p); }
        quiet_hook();
        for n in 0..trials / 2 {
            let b = &bases[rng.below(bases.len())]; let (mut old, mut new, mut t, mut ext) = (b.old.clone(), b.new.clone(), copy_t(&b.t), b.ext.clone());
            let before = jcase("x", b.limbs, b.p.g, "", old.as_ref(), &new, &t, ext.as_deref(), "0");
            let k = 1 + rng.below(2); let mut what = Vec::new(); for _ in 0..k { what.push(mut_case(&mut rng, &b.p, &mut old, &mut new, &mut t, &mut ext)); }
            if jcase("x", b.limbs, b.p.g, "", old.as_ref(), &new, &t, ext.as_deref(), "0") == before { continue; }
            tried += 1; let what = what.join(" + ");
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &ext { Some(es) => { let ok = dict::verify_flush(&b.p, old.as_ref(), &new, es, &t); (ok, ok) } None => dict::verify_parts(&b.p, old.as_ref(), &new, &t) }));
            match r {
                Err(e) => { panics += 1; let ent = pan.entry(format!("{} at {}", short(&panic_msg(&e)), last_at())).or_insert((0, format!("{}: {}", b.name, what))); ent.0 += 1; }
                Ok((m, c)) => {
                    if m && c { accepted += 1; *acc.entry(what.clone()).or_insert(0) += 1; }
                    if file != "-" && (n % every == 0 || (m && c)) { exported += 1;
                        cases.push(jcase(if phase == 0 { "transition" } else { "flush" }, b.limbs, b.p.g, &format!("{}: {}", b.name, what.replace('"', "'")), old.as_ref(), &new, &t, ext.as_deref(), &if phase == 0 { format!("[{},{}]", m, c) } else { format!("{}", m && c) })); }
                }
            }
        }
        let _ = std::panic::take_hook();
    }
    table::LIMBS.store(4, Relaxed);
    println!("structfuzz: structurally mutated transitions and flushes tried={} | panics of the Rust verifiers={} | still accepted={}", tried, panics, accepted);
    for (m, (n, first)) in &pan { println!("structfuzz: PANIC {:?} x{}; first: {}", m, n, first); }
    for (w, n) in &acc { println!("structfuzz: ACCEPTED after mutation x{}: {}", n, w); }
    if file != "-" { write_cases(&file, &pdict.unwrap(), &cases); println!("structfuzz: wrote {} cases with the Rust verdicts to {}", exported, file); }
}

// ---------------------------------------------------------------------------------------------------------------- 5. one transition, other batch tables
/// The same pair of digests proved with a batch table of another size (the same entries, or none in a quiet epoch).
/// usage: reviewf batchsize [Q]
pub fn batchsize(a: &[String]) {
    let q: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(4);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut tried, mut acc) = (0usize, 0usize);
    for ep in 0..8 {
        let items = mk("bs", ep, if ep % 3 == 1 { 0 } else { 20 });
        let before = d.clone(); let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
        let epoch = before.epoch + 1; let es: Vec<Entry> = items.iter().enumerate().map(|(k, (l, v))| Entry::new(l, v, epoch, before.seq + 1 + k as u64)).collect();
        let bind = dict::statement(dict::ST_TRANSITION, prev.as_ref(), &dg, Some(&d.chain.as_ref().unwrap().end.st)); let mut sizes = Vec::new();
        for cls in 0..p.g {
            let logn = p.j(cls); if logn == t.batch_logn || (p.b << logn) < es.len() { continue; }
            let n = 1usize << logn; let mut slots = vec![Vec::new(); n]; for (k, e) in es.iter().enumerate() { slots[(k * 7 + 3) % n].push(e.clone()); }
            if slots.iter().any(|s| s.len() > p.b) { continue; }
            let batch = Table::build(&p, Kind::Batch(epoch), logn, slots);
            let mut tabs: Vec<(&Table, bool)> = vec![(&batch, false)];
            for i in 0..=t.target { if let Some(x) = &before.levels[i] { tabs.push((&**x, false)); } if let Some(x) = &d.levels[i] { tabs.push((&**x, true)); } }
            let (pf, _) = merge::prove(&p, &tabs, 0, true, 0, None, None, Some(&bind));
            let audit = d.audit_shared(t.audit.start, t.audit.full, Some((&pf.us[..], t.target)));
            let t2 = Transition { target: t.target, batch_logn: logn, batch_root: batch.root(), batch_pin: batch.pin, merge: pf, audit };
            let ok = dict::verify_transition(&p, prev.as_ref(), &dg, &t2); tried += 1; acc += ok as usize; if ok { sizes.push(format!("2^{} ({} bytes)", logn, t2.bytes())); }
        }
        println!("batchsize: epoch {} ({} updates): honest proof with a batch table of 2^{} slots ({} bytes); also accepted for the same pair of digests, with batch tables of {}", ep + 1, items.len(), t.batch_logn, t.bytes(), if sizes.is_empty() { "-".to_string() } else { sizes.join(", ") });
        prev = Some(dg);
    }
    println!("batchsize: transitions re-proved with another batch-table size: tried={} accepted={}", tried, acc);
}

// ---------------------------------------------------------------------------------------------------------------- 6. two (cut, kept) pairs for one flush
/// A flush message names the tags that stay pending by a cut and a list of positions below it.  Positions at or above the cut may
/// instead be named in the list after raising the cut: the same partition, the same proof, the same digest, another message.
pub fn cutkept() {
    use crate::ledger::*;
    table::LIMBS.store(1, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 6, b: 4 }; let (tb, m, logb) = (40usize, 60usize, 4usize);
    let mut srv = Ledger::new(p, tb, m, logb); srv.lag = 2; let mut aud = Auditor::new(p, tb, logb); let mut shown = 0;
    for ep in 1..=30u64 {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..20).map(|k| (format!("ck-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        let msg = srv.append(&items);
        if msg.flush.is_some() && shown < 2 {
            shown += 1; let size_after = aud.size as u64 + 20;
            let honest = aud.clone().step(&msg).map(|d| d.same(&srv.digest()));
            let mut alts = Vec::new();
            for cut2 in msg.cut + 1..=size_after {
                // every pending position in [cut, cut2) is listed instead
                let mut kept2 = msg.kept.clone(); kept2.extend(msg.cut..cut2);
                let (t, nd) = msg.flush.as_ref().unwrap();
                let m2 = EpochMsg { tags: msg.tags.clone(), roots: msg.roots.clone(), flush: Some((copy_t(t), nd.clone())), cut: cut2, kept: kept2 };
                let r = aud.clone().step(&m2).map(|d| d.same(&srv.digest())); if r == Some(true) { alts.push(cut2); }
            }
            println!("cutkept: epoch {}: honest flush message cut={} kept={:?} accepted with the server's digest={:?} | other (cut, kept) pairs for the same flush proof accepted with the same digest: {} (cuts {}..={}, each listing the positions from the honest cut up to it)", ep, msg.cut, msg.kept, honest, alts.len(), alts.first().copied().unwrap_or(0), alts.last().copied().unwrap_or(0));
        }
        assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
    }
    table::LIMBS.store(4, Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------- 7. the mixed-size commitment
/// Random mixed-size trees: every position opens to the entries at its reductions; wrong index, wrong depth, a changed, missing or
/// extra injected digest, a digest of another array or position, and paths of other lengths must be refused; the multiproof decoder
/// with bit-reversed indices must rebuild the same paths.  usage: reviewf mmcs [TREES]
pub fn mmcs(a: &[String]) {
    use sha2::{Digest as _, Sha256};
    let trees: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(300); let mut rng = Rng(0xC0FFEE1234567); let (mut pos_ok, mut pos_n, mut neg_n, mut neg_acc, mut multi_ok, mut multi_n) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize); let (mut inner_n, mut inner_acc) = (0usize, 0usize);
    let dig = |t: usize, d: usize, x: usize, salt: u64| -> H { let mut h = Sha256::new(); h.update(b"rf"); h.update((t as u64).to_le_bytes()); h.update((d as u64).to_le_bytes()); h.update((x as u64).to_le_bytes()); h.update(salt.to_le_bytes()); h.finalize().into() };
    for t in 0..trees {
        let depth = rng.below(9); let mut depths: Vec<usize> = (0..depth).filter(|_| rng.below(3) == 0).collect(); depths.push(depth);
        let arrays: Vec<(usize, Vec<H>)> = depths.iter().map(|d| (*d, (0..1usize << d).map(|x| dig(t, *d, x, 0)).collect())).collect();
        let mm = merkle::Mmcs::build(arrays.clone()); let root = mm.root(); let has = |d: usize| depths.contains(&d);
        for idx in 0..(1usize << depth) {
            let path = mm.open(idx); let inj = |d: usize| if has(d) { Some(dig(t, d, idx & ((1 << d) - 1), 0)) } else { None };
            pos_n += 1; pos_ok += merkle::mmcs_verify(&root, idx, depth, &inj, &path) as usize;
            if idx % 7 != 0 && depth > 3 { continue; }
            let mut neg = |ok: bool| { neg_n += 1; neg_acc += ok as usize; };
            if depth > 0 { let j = idx ^ (1 << rng.below(depth)); neg(merkle::mmcs_verify(&root, j, depth, &inj, &path)); }                      // the path of another index
            neg(merkle::mmcs_verify(&root, idx + (1 << depth), depth, &inj, &path));                                                              // index beyond the domain
            { let mut p2 = path.clone(); p2.push([0u8; 32]); neg(merkle::mmcs_verify(&root, idx, depth + 1, &|d| if d == depth + 1 { Some(dig(t, depth, idx, 0)) } else { inj(d) }, &p2)); }
            // (a verifier that is told a smaller depth and handed the inner node itself as the leaf digest accepts, as with any Merkle tree;
            //  in the protocol the depth is fixed by the parameters and a leaf digest is a row hash with its own domain tag)
            if depth > 0 { let p2 = path[1..].to_vec(); inner_n += 1; inner_acc += merkle::mmcs_verify(&root, idx & ((1 << (depth - 1)) - 1), depth - 1, &|d| if d == depth - 1 { Some(mm.layers[depth - 1][idx & ((1 << (depth - 1)) - 1)]) } else { inj(d) }, &p2) as usize;
                           if has(depth - 1) { neg(merkle::mmcs_verify(&root, idx & ((1 << (depth - 1)) - 1), depth - 1, &inj, &p2)); } }   // shorter path, the array entry of that depth as the leaf
            for &d in &depths {
                neg(merkle::mmcs_verify(&root, idx, depth, &|dd| if dd == d { Some(dig(t, d, idx & ((1 << d) - 1), 1)) } else { inj(dd) }, &path));   // another digest at (d, position)
                if d < depth { neg(merkle::mmcs_verify(&root, idx, depth, &|dd| if dd == d { None } else { inj(dd) }, &path)); }                 // the injected digest left out
                if (1usize << d) > 1 { let other = (idx + 1) & ((1 << d) - 1); neg(merkle::mmcs_verify(&root, idx, depth, &|dd| if dd == d { Some(dig(t, d, other, 0)) } else { inj(dd) }, &path)); }   // the entry of another position
                for &d2 in &depths { if d2 != d { neg(merkle::mmcs_verify(&root, idx, depth, &|dd| if dd == d { Some(dig(t, d2, idx & ((1 << d2) - 1), 0)) } else { inj(dd) }, &path)); } }   // the entry of another array
            }
            for d in 0..depth { if !has(d) { neg(merkle::mmcs_verify(&root, idx, depth, &|dd| if dd == d { Some([0u8; 32]) } else { inj(dd) }, &path)); } }   // a digest injected where no array lives
        }
        // multiproof: several positions, encoded and decoded at bit-reversed indices
        if depth > 0 {
            let k = 1 + rng.below(6); let xs: Vec<usize> = (0..k).map(|_| rng.below(1 << depth)).collect();
            let items: Vec<(usize, H, Vec<H>)> = xs.iter().map(|x| (merkle::bitrev(*x, depth), dig(t, depth, *x, 0), mm.open(*x))).collect();
            let enc = merkle::compress(depth, &items); let f = |d: usize, r: usize| if has(d) { Some(dig(t, d, r, 0)) } else { None }; let comb = merkle::mmcs_comb(depth, &f);
            let plain: Vec<(usize, H)> = items.iter().map(|x| (x.0, x.1)).collect();
            multi_n += 1; multi_ok += merkle::expand_with(depth, &plain, &enc, &comb).map(|dec| dec.iter().zip(items.iter()).all(|(a, b)| a == &b.2) && enc.len() == merkle::multiproof_siblings(depth, &items.iter().map(|x| x.0).collect::<Vec<_>>())).unwrap_or(false) as usize;
        }
    }
    println!("mmcs: {} random mixed-size trees (depth 0..8, arrays at random depths): honest openings accepted {}/{} | wrong openings (other index, index beyond the domain, longer or shorter path, changed / missing / extra injected digest, digest of another position or array) accepted {}/{} | multiproof round trips with bit-reversed indices and the size formula ok {}/{} | (control: an inner node handed over as the leaf of a shorter tree: accepted {}/{}; in the protocol the depth is fixed and leaves are row hashes)", trees, pos_ok, pos_n, neg_acc, neg_n, multi_ok, multi_n, inner_acc, inner_n);
}

// ---------------------------------------------------------------------------------------------------------------- 8. shared positions without pins
/// The ambiguity attack against the protocol WITHOUT pins but WITH shared query positions (the mode `sharedonly` of `foldlog ambiguity`),
/// split over two transitions.  The table that holds the victim is committed as a word that equals the honest codeword A on about half
/// of the non-systematic positions and the codeword B (victim removed) elsewhere.
///   epoch 1: the merge proof is made for A and the lookup chain follows A.  Both pass together on a draw whose positions all fall
///            where the word equals A (one joint search; the victim's lookup is rejected in this digest).
///   epoch 2: an epoch without updates, audited in full; the lookup chain is rebuilt from B.  The table is above the target, the merge
///            proof does not touch it, and the audit passes when its positions fall where the word equals B.
/// usage: reviewf twoepoch Q RUNS SEED [CAP]
pub fn twoepoch(a: &[String]) {
    use std::sync::Arc;
    let q: usize = a[0].parse().unwrap(); let runs: usize = a.get(1).map(|s| s.parse().unwrap()).unwrap_or(1); let seed0: u64 = a.get(2).map(|s| s.parse().unwrap()).unwrap_or(1); let cap: u64 = a.get(3).map(|s| s.parse().unwrap()).unwrap_or(u64::MAX);
    table::PINS_OFF.store(true, Relaxed); fri::LAYER_PINS_OFF.store(true, Relaxed); dict::SHARED_OFF.store(false, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let mk = |ep: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..30).map(|k| (format!("amb{}-{}", ep, k).into_bytes(), b"key".to_vec())).collect() };
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
    for ep in 0..3 { let t = d.append(&mk(ep), false); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let items = mk(3); let prev = prev.unwrap();
    let mut dh = d.clone(); let th = dh.append(&items, false); let target = th.target; assert!(target >= 1); let dgh = dh.digest(); assert!(dict::verify_transition(&p, Some(&prev), &dgh, &th));
    let vis = |dd: &Dict, dg: &Digest, l: &Vec<u8>| dict::verify_lookup(&p, dg, l, &dd.lookup(l));
    let cands: Vec<Vec<u8>> = (0..3).flat_map(|ep| mk(ep)).map(|x| x.0).filter(|l| vis(&d, &prev, l).map(|h| h.len() == 1).unwrap_or(false) && vis(&dh, &dgh, l).map(|h| h.len() == 1 && h[0].level >= 1 && h[0].level <= target).unwrap_or(false)).collect();
    let (victim, other) = (cands[0].clone(), cands[1].clone());
    let lvl = vis(&dh, &dgh, &victim).unwrap()[0].level; let (lh, addr) = table::label_id(&victim);
    let ta = dh.levels[lvl].clone().unwrap(); let s = (addr as usize) & ((1 << p.j(lvl)) - 1); let c = ta.slots[s].iter().position(|e| e.lh == lh).unwrap();
    let mut slots_b = ta.slots.clone(); slots_b[s].remove(c); let tb = Table::build(&p, Kind::Level(lvl), p.j(lvl), slots_b);        // B: a valid table without the victim's entry
    let es: Vec<Entry> = items.iter().enumerate().map(|(k, (l, v))| Entry::new(l, v, d.epoch + 1, d.seq + 1 + k as u64)).collect(); let batch = crate::batch_table(&p, d.epoch + 1, &es); assert!(batch.root() == th.batch_root);
    let (mut tot1, mut tot2, mut st1, mut st2, mut wins, mut rej_mid, mut hid) = (0u64, 0u64, 0usize, 0usize, 0usize, 0usize, 0usize); let t0 = std::time::Instant::now();
    for run in 0..runs {
        let before = vis(&d, &prev, &victim).map(|h| h.len());
        let mut got = None; let mut k = 0u64;
        while k < cap { k += 1; tot1 += 1;
            let seed = seed0 + 7919 * run as u64 + 104729 * k;
            let use_a = |x: usize| -> bool { if x % (1 << p.rho) == 0 { return false; } let mut z = seed ^ (x as u64).wrapping_mul(0x9E3779B97F4A7C15); z ^= z >> 31; z = z.wrapping_mul(0xBF58476D1CE4E5B9); z ^= z >> 29; z & 1 == 1 };
            let dlen = ta.lde[0].len(); let word: Vec<Vec<u64>> = (0..ta.lde.len()).map(|kk| (0..dlen).map(|x| if use_a(x) { ta.lde[kk][x] } else { tb.lde[kk][x] }).collect()).collect();
            let mut t = (*ta).clone(); t.commit_word(word, ta.lde.clone());                                // committed: the mixed word; chain of this epoch: A
            let mut d1 = dh.clone(); d1.levels[lvl] = Some(Arc::new(t)); d1.strict = false; d1.rebuild_chain(None);
            let bind = dict::statement(dict::ST_TRANSITION, Some(&prev), &d1.digest(), Some(&d1.chain.as_ref().unwrap().end.st)); let top = d1.top().unwrap();
            let t1 = {
                let mut tabs: Vec<(&Table, bool)> = vec![(&batch, false)];
                for i in 0..=target { if let Some(x) = &d.levels[i] { tabs.push((&**x, false)); } if let Some(x) = &d1.levels[i] { tabs.push((&**x, true)); } }
                let (pf, _) = merge::prove(&p, &tabs, 0, true, 0, None, None, Some(&bind));
                let audit = d1.audit_shared(top, true, Some((&pf.us[..], target)));
                Transition { target, batch_logn: batch.logn, batch_root: batch.root(), batch_pin: batch.pin, merge: pf, audit }
            };
            let dg1 = d1.digest();
            if dict::verify_transition(&p, Some(&prev), &dg1, &t1) { got = Some((d1, dg1)); break; }
        }
        let (d1, dg1) = match got { Some(x) => x, None => continue }; st1 += 1;
        let mid = vis(&d1, &dg1, &victim).map(|h| h.len()); rej_mid += mid.is_none() as usize;
        let mut got2 = None; let mut k = 0u64;
        while k < cap { k += 1; tot2 += 1;
            let mut d2 = d1.clone(); let mut t = (**d2.levels[lvl].as_ref().unwrap()).clone(); t.chain_lde = Some(tb.lde.clone()); d2.levels[lvl] = Some(Arc::new(t));
            d2.incremental = false; d2.strict = false; d2.merge_nonce = k;                                  // the nonce re-draws the shared positions; the digest stays the same
            let t2 = d2.append(&[], false); let dg2 = d2.digest();
            if dict::verify_transition(&p, Some(&dg1), &dg2, &t2) { got2 = Some((d2, dg2, t2.target, t2.audit.full)); break; }
        }
        let (d2, dg2, tg2, full2) = match got2 { Some(x) => x, None => continue }; st2 += 1;
        let after = vis(&d2, &dg2, &victim).map(|h| h.len()); let oth = vis(&d2, &dg2, &other).map(|h| h.len());
        hid += (after == Some(0)) as usize; let win = before == Some(1) && after == Some(0) && oth == Some(1) && dg1.roots[lvl] == dg2.roots[lvl]; wins += win as usize;
        if run == 0 { eprintln!("q={} first run: victim in level {} (target of epoch 1: {}); victim hits before={:?}, after epoch 1={:?} (None = lookup rejected), after epoch 2 (no updates, target {}, full audit {})={:?}; another label={:?}", q, lvl, target, before, mid, tg2, full2, after, oth); }
    }
    let pred = (0.5f64 + 0.5f64.powi(p.rho as i32 + 1)).powi(q as i32);
    println!("{{\"q\":{},\"pins\":false,\"positions\":\"shared by the merge proof and the chain audit\",\"strategy\":\"two transitions: (merge proof + chain for A), then an epoch without updates with the chain for B\",\"runs\":{},\"attempt_cap_per_stage\":{},\"forgeries\":{},\"epoch1_accepted\":{},\"victim_lookup_rejected_after_epoch1\":{},\"epoch2_accepted\":{},\"victim_shown_absent_after_epoch2\":{},\"mean_attempts_epoch1\":{:.1},\"mean_attempts_epoch2\":{:.1},\"predicted_each_((1+rate)/2)^-q\":{:.1},\"rate^-q\":{:.0},\"seconds\":{:.1}}}",
        q, runs, if cap == u64::MAX { "null".to_string() } else { cap.to_string() }, wins, st1, rej_mid, st2, hid, tot1 as f64 / runs as f64, tot2 as f64 / st1.max(1) as f64, 1.0 / pred, 2f64.powi((p.rho * q) as i32), t0.elapsed().as_secs_f64());
    table::PINS_OFF.store(false, Relaxed); fri::LAYER_PINS_OFF.store(false, Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------- 9. parameters the verifiers accept but cannot handle
/// `ledger::params_ok` (and the dictionary verifiers, which have no parameter check) accept parameters whose top domain exceeds the
/// two-adicity of the field (or whose top level has more than 2^32 slots).  A message made of zeros then drives the verifier into
/// `gf::root(k)` with k > 32.
pub fn badparams() {
    quiet_hook();
    // (a) dictionary: rho 3, a 3, j0 3, g 10 -> the domain of level 9 would have 2^33 points
    {
        let p = Params { rho: 3, a: 3, j0: 3, g: 10, q: 2, b: 4 }; let top = 9usize; let z32 = [0u8; 32];
        let mut new = Digest { epoch: 1, roots: vec![None; p.g], pins: vec![None; p.g], groots: vec![z32; p.g], lpins: vec![E::ZERO; p.g], fin: vec![E::ZERO; 1 << p.j0] };
        new.roots[top] = Some([7u8; 32]); new.pins[top] = Some(E::ZERO);
        // a Merkle tree all of whose leaves are the same coset: one sibling list opens every position
        let coset = vec![E::ZERO; 1 << p.a]; let depth = p.dlog(top) - p.a; let mut h = fri::leaf_hash(&coset); let mut sibs = Vec::new(); for _ in 0..depth { sibs.push(h); h = merkle::node(&h, &h); }
        let mut groots = vec![z32; top + 1]; groots[top] = h;
        let tp = |kind: Kind| merge::TabProof { ev_main: vec![E::ZERO; kind.cw(&p) * p.b], ev_w: vec![E::ZERO; p.b], ev_q: E::ZERO, w0: E::ZERO, mult_root: None, mult_pin: None, ev_m: vec![] };
        let qy = merge::Query { ops: (0..top).map(|_| (coset.clone(), sibs.clone())).collect(), rows: vec![Vec::new(); top + 1], pa: vec![], pq: vec![] };
        let pf = MergeProof { tabs: vec![tp(Kind::Batch(1)), tp(Kind::Level(top))], aux_root: z32, q_root: z32, groots, fin: vec![E::ZERO; 1 << p.j0], queries: vec![qy.clone(), qy], multi_bytes: 0, us: vec![] };
        let t = Transition { target: top, batch_logn: p.j0, batch_root: [1u8; 32], batch_pin: E::ZERO, merge: pf, audit: Audit { start: top, full: true, paths: vec![Path { ops: vec![], rows: vec![] }; p.q], multi_bytes: 0 } };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_transition(&p, None, &new, &t)));
        println!("badparams: dictionary, {:?} (domain of the top level 2^{}): verify_transition on a first transition made of zeros -> {}   (must return false, not panic)", p, p.dlog(top), match r { Ok(v) => format!("returned {}", v), Err(e) => format!("PANIC {:?} at {}", panic_msg(&e), last_at()) });
    }
    // (b) ledger: rho 3, a 3, j0 3, g 11 -> level 10 would have 2^33 slots; params_ok accepts it
    {
        use crate::ledger::*; table::LIMBS.store(1, Relaxed);
        let p = Params { rho: 3, a: 3, j0: 3, g: 11, q: 2, b: 4 }; let (tb, logb) = (40usize, 4usize); let z32 = [0u8; 32];
        // (after the fix `Auditor::new` refuses these parameters; the auditor is put together by hand so that `step` itself is exercised)
        let ok = params_ok(&p, tb, logb); let mut aud = Auditor { p, tb, epoch: 0, size: 0, peaks: Vec::new(), pending: Pending::new(logb), list: Vec::new(), index: None, hashes: 0 };
        let mut nd = Digest { epoch: 1, roots: vec![None; p.g], pins: vec![None; p.g], groots: vec![z32], lpins: vec![E::ZERO], fin: vec![E::ZERO; 1 << p.j0] };
        nd.roots[0] = Some([7u8; 32]); nd.pins[0] = Some(E::ZERO);
        let kind = Kind::Level(0);
        let pf = MergeProof { tabs: vec![merge::TabProof { ev_main: vec![E::ZERO; kind.cw(&p) * p.b], ev_w: vec![E::ZERO; p.b], ev_q: E::ZERO, w0: E::ZERO, mult_root: None, mult_pin: None, ev_m: vec![] }], aux_root: z32, q_root: z32, groots: vec![z32], fin: vec![E::ZERO; 1 << p.j0],
                              queries: vec![merge::Query { ops: vec![], rows: vec![Vec::new()], pa: vec![], pq: vec![] }; p.q], multi_bytes: 0, us: vec![] };
        let t = Transition { target: 0, batch_logn: 0, batch_root: z32, batch_pin: E::ZERO, merge: pf, audit: Audit { start: 0, full: true, paths: vec![Path { ops: vec![], rows: vec![] }; p.q], multi_bytes: 0 } };
        let msg = EpochMsg { tags: ef_encode(&[12345u64], tb), roots: vec![[9u8; 32]], flush: Some((t, nd)), cut: 1, kept: vec![] };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| aud.step(&msg).is_some()));
        println!("badparams: ledger, {:?} tb={} logb={}: params_ok={} (top level 2^{} slots; must be false); Auditor::step on a first flush message made of zeros -> {}   (must return accepted=false, not panic)", p, tb, logb, ok, p.j(p.g - 1), match r { Ok(v) => format!("returned accepted={}", v), Err(e) => format!("PANIC {:?} at {}", panic_msg(&e), last_at()) });
        table::LIMBS.store(4, Relaxed);
    }
    // (c) a = 0: the verifiers divide by the fold arity exponent
    {
        let p = Params { rho: 3, a: 0, j0: 3, g: 2, q: 2, b: 4 }; let z32 = [0u8; 32];
        let mut new = Digest { epoch: 1, roots: vec![None; p.g], pins: vec![None; p.g], groots: vec![z32], lpins: vec![E::ZERO], fin: vec![E::ZERO; 1 << p.j0] };
        new.roots[0] = Some([7u8; 32]); new.pins[0] = Some(E::ZERO);
        let t = Transition { target: 0, batch_logn: p.j0, batch_root: [1u8; 32], batch_pin: E::ZERO, merge: MergeProof { tabs: vec![], aux_root: z32, q_root: z32, groots: vec![z32], fin: vec![], queries: vec![], multi_bytes: 0, us: vec![] }, audit: Audit { start: 0, full: true, paths: vec![], multi_bytes: 0 } };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_transition(&p, None, &new, &t)));
        table::LIMBS.store(1, Relaxed); let okp = crate::ledger::params_ok(&p, 40, 4); table::LIMBS.store(4, Relaxed);
        println!("badparams: {:?} (ledger::params_ok={}; must be false): verify_transition on an empty transition -> {}   (must return false, not panic)", p, okp, match r { Ok(v) => format!("returned {}", v), Err(e) => format!("PANIC {:?} at {}", panic_msg(&e), last_at()) });
    }
    // (d) a = 8: `fri::fold_coset` has tables for a < 8 only; a reader's verifier reaches it with a digest and a path made of zeros
    {
        let p = Params { rho: 1, a: 8, j0: 0, g: 2, q: 2, b: 1 }; let z32 = [0u8; 32];
        let same_leaf_tree = |leaf: H, depth: usize| -> (H, Vec<H>) { let mut h = leaf; let mut sibs = Vec::new(); for _ in 0..depth { sibs.push(h); h = merkle::node(&h, &h); } (h, sibs) };
        let row = vec![0u64; Kind::Level(1).cw(&p) * p.b]; let (troot, tpath) = same_leaf_tree(merkle::hash_row(&row), p.dlog(1));
        let coset = vec![E::ZERO; 1 << p.a]; let (groot, gpath) = same_leaf_tree(fri::leaf_hash(&coset), p.dlog(1) - p.a);
        let d = Digest { epoch: 1, roots: vec![None, Some(troot)], pins: vec![None, Some(E::ZERO)], groots: vec![z32, groot], lpins: vec![E::ZERO, E::ZERO], fin: vec![E::ZERO; 1 << p.j0] };
        let path = Path { ops: vec![(coset, gpath)], rows: vec![Some((row, tpath)), None] };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_lookup(&p, &d, b"anyone", &path).map(|h| h.len())));
        table::LIMBS.store(1, Relaxed); let okp = crate::ledger::params_ok(&p, 40, 4); table::LIMBS.store(4, Relaxed);
        println!("badparams: {:?} (ledger::params_ok={}; must be false): verify_lookup on a digest and a path made of zeros -> {}   (must return None, not panic)", p, okp, match r { Ok(v) => format!("returned {:?}", v), Err(e) => format!("PANIC {:?} at {}", panic_msg(&e), last_at()) });
    }
    // (e) ledger with one cell per slot: params_ok accepts it, the server's default block size is b - 1 = 0
    {
        use crate::ledger::*; table::LIMBS.store(1, Relaxed);
        let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 2, b: 1 }; let okp = params_ok(&p, 40, 4);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut srv = Ledger::new(p, 40, 10, 4); srv.append(&[(b"x".to_vec(), b"v".to_vec())]).flush.is_some() }));
        println!("badparams: ledger, {:?} (params_ok={}; must be false: a block needs at least one cell besides the room left for other labels): creating a server and appending -> {}   (the constructor must refuse the parameters)", p, okp, match r { Ok(v) => format!("returned (flush={})", v), Err(e) => format!("refused: {:?} at {}", panic_msg(&e), last_at()) });
        table::LIMBS.store(4, Relaxed);
    }
    let _ = std::panic::take_hook();
}

// ---------------------------------------------------------------------------------------------------------------- 10. small accepted cases for the Python scripts
/// Accepted transitions (suffix and full audits, with and without updates), accepted flushes, and one transition of a two-level
/// dictionary in which every level holds a table, in the layout of `auditexport`.  usage: reviewf bases FILE [Q]
pub fn bases(a: &[String]) {
    let q: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(2); let mut cases = Vec::new();
    let bd = bases_dict(q); let p = bd[0].p;
    for b in &bd { cases.push(jcase("transition", 4, b.p.g, &format!("intact: {}", b.name), b.old.as_ref(), &b.new, &b.t, None, "[true,true]")); }
    for b in &bases_flush(q) { cases.push(jcase("flush", 1, b.p.g, &format!("intact: {}", b.name), b.old.as_ref(), &b.new, &b.t, b.ext.as_deref(), "true")); }
    table::LIMBS.store(4, Relaxed);
    // two levels, both occupied in the new digest (written with the top-level parameters of the file except g, which a case may override)
    let p2 = Params { g: 2, ..p }; let mut d = Dict::new(p2); let mut prev: Option<Digest> = None;
    for (ep, n) in [6usize, 6, 5].iter().enumerate() {
        let t = d.append(&mk("tl", ep, *n), true); let dg = d.digest(); assert!(dict::verify_transition(&p2, prev.as_ref(), &dg, &t));
        if dg.roots.iter().all(|r| r.is_some()) { cases.push(jcase("transition", 4, 2, "intact: two-level dictionary, every level holds a table", prev.as_ref(), &dg, &t, None, "[true,true]")); }
        prev = Some(dg);
    }
    write_cases(&a[0], &p, &cases);
    println!("bases: wrote {} accepted cases (q = {}) to {}", cases.len(), q, a[0]);
}

// ---------------------------------------------------------------------------------------------------------------- 11. skip proofs: the level field
/// Every aligned dyadic interval of a run with epochs without updates: the honest skip proof must be accepted; the same proof with any
/// other level field, with the proof removed, or with the proof of another interval must be rejected; no panics.
/// usage: reviewf spans [Q]
pub fn spans(a: &[String]) {
    let q: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(4);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q, b: 4 };
    let sizes = [0usize, 0, 40, 0, 40, 40, 0, 0, 5, 0, 40, 3, 0, 40, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 0];
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut snaps, mut digs) = (Vec::new(), Vec::new());
    for (ep, n) in sizes.iter().enumerate() { let t = d.append(&mk("sp", ep, *n), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg); }
    quiet_hook();
    let (mut n, mut ok, mut none_proofs, mut alt_t, mut alt_t_acc, mut alt_p, mut alt_p_acc, mut panics) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize); let mut first_bad: Option<String> = None;
    let mut all: Vec<(usize, usize, Span)> = Vec::new();
    let mut len = 1usize;
    while len < sizes.len() {
        let mut s = len;                                                   // epochs are 1-based: digs[i] is the digest of epoch i + 1
        while s + len <= sizes.len() {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut later = snaps[s + len - 1].clone(); later.strict = true; later.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[s + len - 1]), false) }));
            match r {
                Err(e) => { panics += 1; if first_bad.is_none() { first_bad = Some(format!("honest prover panicked for ({}, {}]: {} at {}", s, s + len, panic_msg(&e), last_at())); } }
                Ok(sp) => {
                    n += 1; let acc = dict::verify_span(&p, &digs[s - 1], &digs[s + len - 1], &sp); ok += acc as usize; none_proofs += sp.proof.is_none() as usize;
                    if !acc && first_bad.is_none() { first_bad = Some(format!("honest skip proof over ({}, {}] REJECTED (level field {}, proof present {})", s, s + len, sp.t, sp.proof.is_some())); }
                    for t2 in 0..p.g + 2 { if t2 == sp.t { continue; } let s2 = Span { t: t2, proof: sp.proof.clone() };
                        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_span(&p, &digs[s - 1], &digs[s + len - 1], &s2)));
                        alt_t += 1; match r { Ok(x) => { alt_t_acc += x as usize; if x && first_bad.is_none() { first_bad = Some(format!("skip proof over ({}, {}] accepted with level field {} as well as {}", s, s + len, t2, sp.t)); } } Err(_) => panics += 1 } }
                    all.push((s, len, sp));
                }
            }
            s += len;
        }
        len *= 2;
    }
    // presence of the proof flipped, or the proof of another interval
    for i in 0..all.len() {
        let (s, len, sp) = (all[i].0, all[i].1, &all[i].2);
        let donor = all.iter().enumerate().find(|(j, x)| *j != i && x.2.proof.is_some()).map(|(_, x)| x.2.proof.clone().unwrap());
        let alts: Vec<Option<MergeProof>> = match (&sp.proof, donor) { (Some(_), Some(dn)) => vec![None, Some(dn)], (Some(_), None) => vec![None], (None, Some(dn)) => vec![Some(dn)], (None, None) => vec![] };
        for pf in alts { for t2 in 0..p.g { let s2 = Span { t: t2, proof: pf.clone() };
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_span(&p, &digs[s - 1], &digs[s + len - 1], &s2)));
            alt_p += 1; match r { Ok(x) => { alt_p_acc += x as usize; if x && first_bad.is_none() { first_bad = Some(format!("skip proof over ({}, {}] accepted with a foreign or missing proof (level field {})", s, s + len, t2)); } } Err(_) => panics += 1 } } }
    }
    let _ = std::panic::take_hook();
    println!("spans: {} aligned dyadic intervals of a 32-epoch run (20 epochs without updates): honest skip proofs accepted {}/{} ({} of them carry no proof: nothing changed) | other level fields: tried={} accepted={} | proof removed, added or taken from another interval, every level field: tried={} accepted={} | panics={}{}", n, ok, n, none_proofs, alt_t, alt_t_acc, alt_p, alt_p_acc, panics, first_bad.map(|x| format!(" | FIRST PROBLEM: {}", x)).unwrap_or_default());
}
