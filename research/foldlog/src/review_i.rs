//! Review H: experiments of the independent reviewer of the changes made after review F (parameter gate, `well_formed`, the top
//! level in the chain transcript, the canonical flush message) and of `verify_ledger_audit.py`.
//! Private copy.  Every experiment is one command: `foldlog reviewi NAME [ARGS]`.
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::dict::{self, Audit, Dict, Digest, Path, Span, Transition};
use crate::fri::{self, Params};
use crate::gf::{self, E};
use crate::ledger::{self, Auditor, EpochMsg, LDigest, Ledger, Mmr, Pending};
use crate::merge::{self, MergeProof, TabPub};
use crate::merkle::{self, H};
use crate::review_f::{copy_t, jcase, je, jes, jhs, jmerge, jold, jtrans, Rng};
use crate::table::{self, Entry, Kind, Table};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering::Relaxed;

pub fn run(a: &[String]) {
    let rest = if a.is_empty() { &a[..] } else { &a[1..] };
    match a.first().map(|s| s.as_str()).unwrap_or("") {
        "gate" => gate(rest),
        "ef" => ef(rest),
        "laudit" => laudit(rest),
        "cutspace" => cutspace(rest),
        "honest" => honest(rest),
        "dfuzz" => dfuzz(rest),
        "logb" => logb_alloc(rest),
        "unbound" => unbound(rest),
        "dictfull" => dictfull(rest),
        "blockcap" => blockcap(rest),
        "peaks" => peaks(rest),
        "efalloc" => efalloc(rest),
        "lookups" => lookups(rest),
        "mergeapi" => mergeapi(),
        other => println!("unknown reviewi command {:?}", other),
    }
}

// ---------------------------------------------------------------------------------------------------------------- helpers
static LAST_PANIC_AT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
fn quiet_hook() { if std::env::var("REVIEWI_LOUD").is_ok() { return; } std::panic::set_hook(Box::new(|info| { let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or("?".into()); if let Ok(mut g) = LAST_PANIC_AT.lock() { *g = loc; } })); }
fn last_at() -> String { LAST_PANIC_AT.lock().map(|g| g.clone()).unwrap_or_default() }
fn panic_msg(e: &Box<dyn std::any::Any + Send>) -> String { e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned()).unwrap_or("?".into()) }
fn hexs(b: &[u8]) -> String { b.iter().map(|x| format!("{:02x}", x)).collect() }
fn jld(d: &LDigest) -> String {
    format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size,
        d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, crate::hx(h))).collect::<Vec<_>>().join(","), crate::hx(&d.pend_root), crate::hx(&d.ph), d.index.as_ref().map(|x| crate::jdigest(x)).unwrap_or("null".into()))
}
/// `same`: the flush part is the one of the untampered message and is not written again
fn jmsg(m: &EpochMsg, same: bool) -> String {
    format!("{{\"tags\":\"{}\",\"roots\":{},\"flush\":{},\"cut\":{},\"kept\":{:?}}}", hexs(&m.tags), jhs(&m.roots),
        if same && m.flush.is_some() { "\"same\"".to_string() } else { m.flush.as_ref().map(|(t, d)| format!("{{\"t\":{},\"digest\":{}}}", jtrans(t), crate::jdigest(d))).unwrap_or("null".into()) }, m.cut, m.kept)
}
fn copy_msg(m: &EpochMsg) -> EpochMsg { EpochMsg { tags: m.tags.clone(), roots: m.roots.clone(), flush: m.flush.as_ref().map(|(t, d)| (copy_t(t), d.clone())), cut: m.cut, kept: m.kept.clone() } }
/// everything an auditor holds, as a string (to compare two auditor states)
fn aud_state(a: &Auditor) -> String {
    format!("{} {} {:?} {:?} {} {:?} {}", a.epoch, a.size, a.peaks, a.list, crate::hx(&a.pending.root()), a.pending.buckets, a.index.as_ref().map(|d| crate::jdigest(d)).unwrap_or("null".into()))
}

// ---------------------------------------------------------------------------------------------------------------- 1. the parameter gate of lookups
/// `dict::verify_lookup` checks `Params::ok`, which includes 1 <= q <= 65536, although a lookup does not use q.  The Python lookup
/// verifier calls `params_ok(par)` without q.  Writes lookups with the Rust verdict under q = 0, q = 65537 and a valid q.
/// usage: reviewi gate FILE
pub fn gate(a: &[String]) {
    table::LIMBS.store(4, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 3, b: 4 };
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None;
    for ep in 0..4 { let items: Vec<(Vec<u8>, Vec<u8>)> = (0..30).map(|k| (format!("g{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect(); let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
    let dg = prev.unwrap(); let mut runs = Vec::new();
    for q in [3usize, 0, 65537, 1, 65536] {
        let p2 = Params { q, ..p }; let mut cases = Vec::new();
        for l in ["g1-3", "g3-7", "nobody"] {
            let pf = d.lookup(l.as_bytes()); let r = dict::verify_lookup(&p2, &dg, l.as_bytes(), &pf);
            let hits = r.as_ref().map(|h| format!("[{}]", h.iter().map(|x| format!("[{},{},{:?}]", x.epoch, x.level, x.vh)).collect::<Vec<_>>().join(","))).unwrap_or("null".into());
            println!("gate: q={} label={} rust verify_lookup accepted={}", q, l, r.is_some());
            cases.push(format!("{{\"label\":\"{}\",\"rust_hits\":{},\"proof\":{}}}", l, hits, crate::jpath(&pf)));
        }
        runs.push(format!("{{\"q\":{},\"digest\":{},\"cases\":[{}]}}", q, crate::jdigest(&dg), cases.join(",")));
    }
    let js = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"runs\":[{}]}}", gf::DEG, p.rho, p.a, p.j0, p.g, p.b, runs.join(","));
    std::fs::write(&a[0], js).unwrap(); println!("gate: wrote {}", a[0]);
}

// ---------------------------------------------------------------------------------------------------------------- 2. Elias-Fano
#[derive(Default)]
struct Bits { b: Vec<u8>, n: usize }
impl Bits { fn put(&mut self, v: u64, bits: usize) { for i in 0..bits { if self.n % 8 == 0 { self.b.push(0); } if (v >> i) & 1 == 1 { *self.b.last_mut().unwrap() |= 1 << (self.n % 8); } self.n += 1; } } }
/// Elias-Fano style bytes with a free count field, a free split field and values in any order: low parts of `l` bits, then for each
/// value the unary code of its high part minus the previous high part (or of nothing, if that would be negative).
fn ef_raw(nf: u32, lf: u8, l: usize, vals: &[u64]) -> Vec<u8> {
    let mut w = Bits::default(); for t in vals { w.put(*t, l.min(64)); }
    let mut prev = 0u64; for t in vals { let h = if l >= 64 { 0 } else { t >> l }; let gap = h.saturating_sub(prev).min(1 << 16); for _ in 0..gap { w.put(0, 1); } w.put(1, 1); prev = prev.max(h); }
    let mut out = nf.to_le_bytes().to_vec(); out.push(lf); out.extend(w.b); out
}
fn split_of(n: usize, tb: usize) -> usize { let mut l = 0usize; while l < tb && ((n as u128) << (l + 1)) <= (1u128 << tb) { l += 1; } l }
/// Random tag lists and random damage to their encodings.  For every byte string the decoder accepts: the list is sorted, below 2^tb,
/// and encodes back to the same bytes (one encoding per list).  Writes (tb, bytes, decoder's answer) lines for the Python decoder.
/// usage: reviewi ef TRIALS [FILE|-] [SEED] [EXPORT_EVERY]
pub fn ef(a: &[String]) {
    let trials: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(200000); let file = a.get(1).cloned().unwrap_or("-".into());
    let seed: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1); let every: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(20);
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1); quiet_hook();
    let (mut round, mut round_bad, mut mutated, mut acc, mut noncanon, mut panics, mut badlist) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut lines: Vec<String> = Vec::new(); let mut first: Option<String> = None; let mut kinds: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for trial in 0..trials {
        // "small": tag lengths below the ledger's range, to reach the split l = 0 (more than 2^(tb-1) tags) with short lists
        let tb = if a.get(4).map(|s| s == "small").unwrap_or(false) { [1usize, 2, 3, 5, 8, 12][rng.below(6)] } else { [33usize, 34, 35, 40, 48, 61, 62][rng.below(7)] }; let mask = (1u64 << tb) - 1;
        let n = [0usize, 0, 1, 1, 2, 3, 4, 7, 8, 9, 31, 64, 300][rng.below(13)];
        let style = rng.below(7);
        let mut tags: Vec<u64> = (0..n).map(|k| match style { 0 => rng.next() & mask, 1 => 0, 2 => mask, 3 => mask - (rng.next() % 5).min(mask), 4 => (rng.next() % 7) & mask, 5 => (rng.next() & mask) >> rng.below(tb), _ => (k as u64 * (mask / (n as u64 + 1))) & mask }).collect();
        tags.sort_unstable();
        let enc = ledger::ef_encode(&tags, tb); round += 1;
        if ledger::ef_decode(&enc, tb).as_ref() != Some(&tags) { round_bad += 1; if first.is_none() { first = Some(format!("round trip failed: tb={} tags={:?}", tb, tags)); } }
        let l = split_of(n, tb);
        let (kind, bytes): (&'static str, Vec<u8>) = match rng.below(24) {
            0 => ("intact", enc.clone()),
            1 => { let mut b = enc.clone(); if b.len() > 5 { let i = 5 + rng.below(b.len() - 5); b[i] ^= 1 << rng.below(8); } ("one data bit flipped", b) }
            2 => { let mut b = enc.clone(); b.push(0); ("one zero byte appended", b) }
            3 => { let mut b = enc.clone(); b.push(1 << rng.below(8)); ("one non-zero byte appended", b) }
            4 => { let mut b = enc.clone(); b.pop(); ("last byte removed", b) }
            5 => { let mut b = enc.clone(); let i = rng.below(4); b[i] ^= 1 << rng.below(8); ("count field: one bit flipped", b) }
            6 => { let mut b = enc.clone(); b[4] = b[4].wrapping_add(1); ("split field + 1", b) }
            7 => { let mut b = enc.clone(); b[4] = b[4].wrapping_sub(1); ("split field - 1", b) }
            8 => { let l2 = if l > 0 { l - 1 } else { l + 1 }; ("re-encoded with another split, split field says so", ef_raw(n as u32, l2 as u8, l2, &tags)) }
            9 => { let l2 = if l > 0 { l - 1 } else { l + 1 }; ("re-encoded with another split, split field unchanged", ef_raw(n as u32, l as u8, l2, &tags)) }
            10 => { let mut t2 = tags.clone(); if n >= 2 { let i = rng.below(n - 1); t2.swap(i, i + 1); } ("two neighbours exchanged", ef_raw(n as u32, l as u8, l, &t2)) }
            11 => { let mut t2 = tags.clone(); t2.reverse(); ("list reversed", ef_raw(n as u32, l as u8, l, &t2)) }
            12 => { let mut t2 = tags.clone(); if n > 0 { let i = rng.below(n); t2[i] = t2[i].wrapping_add(1u64 << tb); } t2.sort_unstable(); ("one tag raised by 2^tb", ef_raw(n as u32, l as u8, l, &t2)) }
            13 => { ("count field + 1, data unchanged", ef_raw(n as u32 + 1, split_of(n + 1, tb) as u8, l, &tags)) }
            14 => { if n == 0 { ("intact", enc.clone()) } else { ("count field - 1, data unchanged", ef_raw(n as u32 - 1, split_of(n - 1, tb) as u8, l, &tags)) } }
            15 => { ("count field 2^32 - 1", { let mut b = enc.clone(); b[0] = 255; b[1] = 255; b[2] = 255; b[3] = 255; b }) }
            16 => { let k = rng.below(7); ("fewer than six bytes", enc.iter().cloned().chain(std::iter::repeat(0)).take(k).collect()) }
            17 => { ("empty list with a data byte", vec![0, 0, 0, 0, tb as u8, 0]) }
            18 => { ("empty list with another split", vec![0, 0, 0, 0, (tb as u8).wrapping_sub(1 + rng.below(3) as u8)]) }
            19 => { let mut b = enc.clone(); if b.len() > 5 { let last = b.len() - 1; b[last] |= 0x80; } ("top bit of the last byte set", b) }
            20 => { let mut t2 = tags.clone(); if n > 0 { let x = t2[rng.below(n)]; t2.push(x); t2.sort_unstable(); } ("one tag twice (canonical encoding)", ledger::ef_encode(&t2, tb)) }
            21 => { let len = 5 + rng.below(40); let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect(); let nn = rng.below(12); b[0] = nn as u8; b[1] = 0; b[2] = 0; b[3] = 0; b[4] = split_of(nn, tb) as u8; ("random data behind a plausible header", b) }
            22 => { let split = split_of(n, tb); ("split field = tb", ef_raw(n as u32, tb as u8, split, &tags)) }
            _ => { let mut b = enc.clone(); b.extend([0u8; 9]); ("nine zero bytes appended", b) }
        };
        let changed = bytes != enc; if changed { mutated += 1; }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| ledger::ef_decode(&bytes, tb)));
        let r = match r { Ok(x) => x, Err(e) => { panics += 1; if first.is_none() { first = Some(format!("PANIC {} at {} on tb={} bytes={}", panic_msg(&e), last_at(), tb, hexs(&bytes))); } None } };
        let ent = kinds.entry(kind).or_insert((0, 0)); ent.0 += 1;
        if let Some(list) = &r {
            ent.1 += 1; if changed { acc += 1; }
            if list.iter().any(|t| t >> tb != 0) || list.windows(2).any(|w| w[0] > w[1]) { badlist += 1; if first.is_none() { first = Some(format!("decoder returned an unsorted or too large list: tb={} bytes={}", tb, hexs(&bytes))); } }
            else if ledger::ef_encode(list, tb) != bytes { noncanon += 1; if first.is_none() { first = Some(format!("SECOND ENCODING accepted ({}): tb={} bytes={} list={:?}", kind, tb, hexs(&bytes), list)); } }
        }
        if file != "-" && (trial % every == 0 || (changed && r.is_some())) { lines.push(format!("{{\"tb\":{},\"hex\":\"{}\",\"what\":\"{}\",\"rust\":{}}}", tb, hexs(&bytes), kind, r.as_ref().map(|l| format!("{:?}", l)).unwrap_or("null".into()))); }
    }
    let _ = std::panic::take_hook();
    println!("ef: {} lists: round trip failures={} | {} damaged encodings: accepted={} (each must be the canonical encoding of the list it decodes to) | accepted byte strings that are not the encoder's output={} | lists returned unsorted or out of range={} | decoder panics={}", round, round_bad, mutated, acc, noncanon, badlist, panics);
    for (k, (n, ok)) in &kinds { println!("ef:   {:<55} tried={:<7} accepted={}", k, n, ok); }
    if let Some(f) = first { println!("ef: FIRST PROBLEM: {}", f); }
    if file != "-" { std::fs::write(&file, format!("[\n{}\n]\n", lines.join(",\n"))).unwrap(); println!("ef: wrote {} cases to {}", lines.len(), file); }
}

// ---------------------------------------------------------------------------------------------------------------- 3. C4: bucket bits at the edge of the gate
/// `ledger::params_ok` admits bucket bits up to 31; `Auditor::new` then builds a pending table of 2^logb buckets.
/// usage: reviewi logb LOGB        (run it under `ulimit -v`)
pub fn logb_alloc(a: &[String]) {
    table::LIMBS.store(1, Relaxed);
    let logb: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(31);
    let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 2, b: 4 };
    println!("logb: params_ok(p, tb = 40, logb = {}) = {}", logb, ledger::params_ok(&p, 40, logb));
    let t0 = std::time::Instant::now(); let aud = Auditor::new(p, 40, logb);
    println!("logb: Auditor::new returned after {:.2} s; pending table has {} buckets", t0.elapsed().as_secs_f64(), aud.pending.buckets.len());
}

// ---------------------------------------------------------------------------------------------------------------- 4. a server that chooses freely what a flush inserts
/// Built from the public prover functions only.  A flush inserts the pending positions of a given set (those of them that fit), not
/// necessarily a prefix of the pending list; the log leaves are random (an auditor never sees them).
#[derive(Clone)]
pub struct Adv { pub p: Params, pub tb: usize, pub logb: usize, pub mmr: Mmr, pub list: Vec<(u64, u64, u64)>, pub index: Dict, pub has_index: bool, pub epoch: u64, pub suffix: bool }
impl Adv {
    pub fn new(p: Params, tb: usize, logb: usize) -> Adv { Adv { p, tb, logb, mmr: Mmr::default(), list: Vec::new(), index: Dict::new(p), has_index: false, epoch: 0, suffix: true } }
    pub fn digest(&self) -> LDigest {
        let mut pend = Pending::new(self.logb); pend.insert(&self.list);
        LDigest { epoch: self.epoch, size: self.mmr.size() as u64, peaks: self.mmr.peaks(), pend_root: pend.root(), index: if self.has_index { Some(self.index.digest()) } else { None }, ph: ledger::params_hash(&self.p, self.tb, self.logb) }
    }
    /// One epoch with the given tags (sorted here).  `flush`: the positions to insert.  Returns the message and the inserted positions.
    pub fn step(&mut self, rng: &mut Rng, tags: &[u64], flush: Option<&HashSet<u64>>) -> (EpochMsg, Vec<u64>) {
        let e = self.epoch + 1; let s = self.mmr.size(); let mut tags = tags.to_vec(); tags.sort_unstable();
        for _ in 0..tags.len() { let mut h = [0u8; 32]; for c in h.chunks_mut(8) { c.copy_from_slice(&rng.next().to_le_bytes()); } self.mmr.push(h); }
        let roots: Vec<H> = ledger::blocks(s, tags.len()).iter().map(|(l, i)| self.mmr.layers[*l][*i]).collect();
        let its: Vec<(u64, u64, u64)> = tags.iter().enumerate().map(|(k, t)| (*t, (s + k) as u64, e)).collect();
        self.list.extend(&its); self.epoch = e;
        let (mut fl, mut cut, mut kept, mut inserted) = (None, 0u64, Vec::new(), Vec::new());
        if let Some(set) = flush {
            let es: Vec<Entry> = self.list.iter().filter(|x| set.contains(&x.1)).map(ledger::cell).collect();
            if !es.is_empty() {
                let (t, left) = self.index.flush(es.clone(), self.suffix);
                if let Some(t) = t {
                    let leftset: HashSet<u64> = left.iter().map(|c| c.seq).collect();
                    let ins: HashSet<u64> = es.iter().map(|c| c.seq).filter(|x| !leftset.contains(x)).collect();
                    cut = ins.iter().max().unwrap() + 1;
                    kept = self.list.iter().map(|x| x.1).filter(|x| *x < cut && !ins.contains(x)).collect();
                    self.list.retain(|x| !ins.contains(&x.1)); self.has_index = true;
                    fl = Some((t, self.index.digest())); inserted = ins.into_iter().collect(); inserted.sort_unstable();
                }
            }
        }
        (EpochMsg { tags: ledger::ef_encode(&tags, self.tb), roots, flush: fl, cut, kept }, inserted)
    }
}

/// One change to an epoch message.  Returns a label and whether the flush part was touched; None if the change does not apply.
fn tamper(k: usize, rng: &mut Rng, m: &mut EpochMsg, aud: &Auditor, saved: &Option<EpochMsg>, tb: usize) -> Option<(&'static str, bool)> {
    let has = m.flush.is_some(); let tags = ledger::ef_decode(&m.tags, tb)?; let n = tags.len(); let l = split_of(n, tb); let one = E::ONE;
    let size_after = (aud.size + n) as u64; let pend: Vec<u64> = aud.list.iter().map(|x| x.1).chain(aud.size as u64..size_after).collect();
    let pending_below = |cut: u64, kept: &[u64]| pend.iter().cloned().find(|x| *x < cut && !kept.contains(x));
    Some(match k {
        0 => { if m.tags.len() <= 5 { return None; } let i = m.tags.len() - 1; m.tags[i] ^= 1; ("tags: last byte changed", false) }
        1 => { m.tags.push(0); ("tags: one more byte", false) }
        2 => { if m.tags.len() <= 5 { return None; } m.tags.pop(); ("tags: last byte missing", false) }
        3 => { m.tags[0] ^= 1; ("tags: count field changed", false) }
        4 => { m.tags[4] ^= 1; ("tags: split field changed", false) }
        5 => { let mut v = tags.clone(); if v.is_empty() { return None; } v[0] ^= 1 << 7; v.sort_unstable(); m.tags = ledger::ef_encode(&v, tb); ("tags: canonical encoding of a list with one other tag", false) }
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
        16 => { if !has { return None; } let x = (0..m.cut).find(|x| !pend.contains(x))?; m.kept.push(x); m.kept.sort_unstable(); m.kept.dedup(); ("kept: a position that is not pending", false) }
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
        29 => { let i = (0..n.saturating_sub(1)).find(|i| tags[*i] != tags[*i + 1])?; let mut v = tags.clone(); v.swap(i, i + 1); m.tags = ef_raw(n as u32, l as u8, l, &v); ("tags: two neighbours exchanged", false) }
        30 => { if n == 0 { return None; } let mut v = tags.clone(); v[n - 1] = v[n - 1].wrapping_add(1u64 << tb); m.tags = ef_raw(n as u32, l as u8, l, &v); ("tags: last tag raised by 2^tb", false) }
        31 => { m.tags = ef_raw(n as u32 + 1, split_of(n + 1, tb) as u8, l, &tags); ("tags: count field + 1, data unchanged", false) }
        32 => { if l == 0 { return None; } m.tags = ef_raw(n as u32, (l - 1) as u8, l - 1, &tags); ("tags: encoded with one low bit fewer", false) }
        33 => { if m.tags.len() <= 5 { return None; } let i = m.tags.len() - 1; if m.tags[i] & 0x80 != 0 { return None; } m.tags[i] |= 0x80; ("tags: top bit of the last byte set", false) }
        34 => { let mut v = tags.clone(); let x = if n > 0 { v[rng.below(n)] } else { rng.next() & ((1u64 << tb) - 1) }; v.push(x); v.sort_unstable(); m.tags = ledger::ef_encode(&v, tb); ("tags: canonical encoding of the list with one more tag", false) }
        35 => { if n == 0 { return None; } let mut v = tags.clone(); v.pop(); m.tags = ledger::ef_encode(&v, tb); ("tags: canonical encoding of the list without its last tag", false) }
        36 => { if !has || m.cut == 0 { return None; } m.kept.push(m.cut - 1); m.kept.sort_unstable(); m.kept.dedup(); ("kept: the position just below the cut", false) }
        37 => { if !has { return None; } m.cut = size_after + 1; ("cut one beyond the end of the log", false) }
        38 => { if !has { return None; } m.cut = u64::MAX; ("cut 2^64 - 1", false) }
        39 => { if m.kept.len() < 2 { return None; } m.kept.swap(0, 1); ("kept: two positions out of order", false) }
        40 => { if !has { return None; } let x = pend.iter().cloned().find(|x| *x >= m.cut)?; m.kept.push(x); ("kept: a pending position at or above the cut", false) }
        41 => { if !has { return None; } let x = pend.iter().cloned().filter(|x| *x >= m.cut).min()?; let old = m.cut; m.cut = x + 1; m.kept.extend(pend.iter().cloned().filter(|y| *y >= old && *y <= x)); ("cut raised to the next pending position, the positions in between listed as kept", false) }
        42 => { m.flush.as_mut()?.0.batch_pin = E([gf::P, 0, 0]); ("flush: pin field of the absent batch table written as p", true) }
        43 => { m.flush.as_mut()?.0.batch_root = [1u8; 32]; ("flush: root field of the absent batch table set", true) }
        44 => { m.flush.as_mut()?.1.epoch = 0; ("flush: new index digest with epoch 0", true) }
        45 => { m.flush.as_mut()?.1.lpins[0] = E([gf::P, 0, 0]); ("flush: unused layer pin of layer 0 written as p", true) }
        46 => { m.flush.as_mut()?.1.groots[0] = [1u8; 32]; ("flush: unused root of layer 0 set", true) }
        47 => { let d = &mut m.flush.as_mut()?.1; let i = (0..d.roots.len()).rev().find(|i| d.roots[*i].is_none())?; d.roots[i] = Some([3u8; 32]); d.pins[i] = Some(one); ("flush: a table added to the new index digest", true) }
        48 => { let d = &mut m.flush.as_mut()?.1; let i = (0..d.pins.len()).find(|i| d.pins[*i].map(|v| v.0[0] < u64::MAX - gf::P).unwrap_or(false))?; let mut v = d.pins[i].unwrap(); v.0[0] += gf::P; d.pins[i] = Some(v); ("flush: second encoding of a pin in the new index digest", true) }
        49 => { let t = &mut m.flush.as_mut()?.0; t.audit.start = if rng.below(2) == 0 { t.audit.start + 1 } else { t.audit.start.wrapping_sub(1) }; ("flush: start layer of the chain audit changed", true) }
        50 => { let d = &mut m.flush.as_mut()?.1; if d.fin.len() < 2 || d.fin[0] == d.fin[1] { return None; } d.fin.swap(0, 1); ("flush: two coefficients of the final polynomial exchanged", true) }
        51 => { if !has { return None; } let x = (aud.size as u64..size_after).find(|x| *x < m.cut && !m.kept.contains(x))?; m.kept.push(x); m.kept.sort_unstable(); ("kept: a position of this epoch's batch", false) }
        52 => { if n == 0 { return None; } m.tags = ledger::ef_encode(&[], tb); ("tags: the empty list", false) }
        53 => { if !has { return None; } let s = saved.as_ref()?; let (t, _) = s.flush.as_ref()?; m.flush.as_mut()?.0 = copy_t(t); ("flush: proof of an earlier flush with the new digest", true) }
        54 => { if !has { return None; } let s = saved.as_ref()?; let (_, d) = s.flush.as_ref()?; m.flush.as_mut()?.1 = d.clone(); ("flush: digest of an earlier flush with the new proof", true) }
        55 => { if !has { return None; } let d = aud.index.clone()?; m.flush.as_mut()?.1 = d; ("flush: the old index digest given as the new one", true) }
        56 => { m.tags[0] = 255; m.tags[1] = 255; m.tags[2] = 255; m.tags[3] = 255; ("tags: count field 2^32 - 1", false) }
        57 => { if m.roots.len() < 2 || m.roots[0] == m.roots[1] { return None; } m.roots.swap(0, 1); ("block roots: two exchanged", false) }
        58 => { *m.roots.first_mut()? = [0u8; 32]; ("block roots: first one all zero", false) }
        59 => { let d = &mut m.flush.as_mut()?.1; d.epoch = gf::P; ("flush: new index digest with epoch p", true) }
        60 => { let d = &mut m.flush.as_mut()?.1; let i = d.fin.iter().position(|e| e.0[2] < u64::MAX - gf::P)?; d.fin[i].0[2] += gf::P; ("flush: second encoding of a coefficient of the final polynomial", true) }
        61 => { let d = &mut m.flush.as_mut()?.1; d.roots.push(None); d.pins.push(None); ("flush: new index digest with one level too many", true) }
        62 => { let d = &mut m.flush.as_mut()?.1; d.lpins.push(E::ZERO); d.groots.push([0u8; 32]); ("flush: new index digest with one chain layer too many", true) }
        63 => { let t = &mut m.flush.as_mut()?.0; let q = t.merge.queries.first()?.clone(); t.merge.queries.push(q); ("flush: one query of the merge proof twice", true) }
        _ => return None,
    })
}
pub const N_TAMPER: usize = 64;

#[derive(Default)]
struct LStats { second: usize, steps: usize, flushes: usize, kept: usize, tam: usize, tam_acc: usize, panics: usize, state_changed: usize, honest_rej: usize, digest_diff: usize, alt: usize, alt_acc: usize, alt_unexpected: usize, adopted: usize,
                by_kind: BTreeMap<String, (usize, usize)>, first: Option<String> }
impl LStats { fn note(&mut self, s: String) { if self.first.is_none() { self.first = Some(s); } } }
fn step_caught(aud: &mut Auditor, m: &EpochMsg) -> Result<Option<LDigest>, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| aud.step(m))).map_err(|e| format!("{} at {}", panic_msg(&e), last_at()))
}
/// Judge the alternatives and `ntam` tampered variants of `msg` against the auditor's state, then the message itself.
/// `want`: the digest the server holds after the message (None: not compared).  Returns the JSON of the step.
fn lstep(st: &mut LStats, rng: &mut Rng, aud: &mut Auditor, mut msg: EpochMsg, alts: Vec<(String, EpochMsg, Option<LDigest>, bool)>, want: Option<&LDigest>, saved: &mut Option<EpochMsg>, ntam: usize, adopt: bool, name: &str) -> String {
    let tb = aud.tb; let mut tam: Vec<String> = Vec::new(); let before = aud_state(aud);
    // the state the untampered message leads to: a changed message that is accepted and leads to the same state is a second encoding
    let honest_state: Option<String> = { let mut c = aud.clone(); match step_caught(&mut c, &msg) { Ok(Some(_)) => Some(aud_state(&c)), _ => None } };
    for (what, m2, wd, exp) in &alts {
        let mut c = aud.clone(); st.alt += 1;
        match step_caught(&mut c, m2) {
            Err(e) => { st.panics += 1; st.note(format!("PANIC in Auditor::step ({}): {} | {}", name, e, what)); }
            Ok(r) => {
                if r.is_some() { st.alt_acc += 1; } else if aud_state(&c) != before { st.state_changed += 1; st.note(format!("state changed by a rejected message ({}): {}", name, what)); }
                if r.is_some() != *exp { st.alt_unexpected += 1; st.note(format!("UNEXPECTED verdict accepted={} ({}): {}", r.is_some(), name, what)); }
                if let (Some(d), Some(w)) = (&r, wd) { if !d.same(w) { st.digest_diff += 1; st.note(format!("auditor digest differs from the server's ({}): {}", name, what)); } }
                tam.push(format!("{{\"what\":\"{}\",\"msg\":{},\"rust\":{}}}", what, jmsg(m2, false), r.as_ref().map(|d| jld(d)).unwrap_or("null".into())));
            }
        }
    }
    let mut ks: Vec<usize> = (0..ntam).map(|_| rng.below(N_TAMPER)).collect(); if msg.flush.is_some() { ks.extend([9usize, 10, 14, 36, 40, 41, 51]); } ks.sort_unstable(); ks.dedup();
    let mut adopt_msg: Option<EpochMsg> = None;
    for k in ks {
        let mut m2 = copy_msg(&msg); let (what, changed) = match tamper(k, rng, &mut m2, aud, saved, tb) { Some(x) => x, None => continue };
        let mut c = aud.clone(); st.tam += 1; let ent = st.by_kind.entry(what.to_string()).or_insert((0, 0)); ent.0 += 1;
        match step_caught(&mut c, &m2) {
            Err(e) => { st.panics += 1; st.note(format!("PANIC in Auditor::step ({}): {} | {}", name, e, what)); }
            Ok(r) => {
                if r.is_some() { st.tam_acc += 1; st.by_kind.get_mut(what).unwrap().1 += 1;
                    if Some(aud_state(&c)) == honest_state && jmsg(&m2, false) != jmsg(&msg, false) { st.second += 1; st.note(format!("SECOND ENCODING: a changed message is accepted and leads to the same auditor state ({}): {}", name, what)); } }
                else if aud_state(&c) != before { st.state_changed += 1; st.note(format!("state changed by a rejected message ({}): {}", name, what)); }
                tam.push(format!("{{\"what\":\"{}\",\"msg\":{},\"rust\":{}}}", what, jmsg(&m2, !changed), r.as_ref().map(|d| jld(d)).unwrap_or("null".into())));
                if adopt && r.is_some() && adopt_msg.is_none() && (k == 57 || k == 58 || k == 7 || k == 5) && rng.below(3) == 0 { adopt_msg = Some(m2); }
            }
        }
    }
    let adopted = adopt_msg.is_some(); if let Some(m2) = adopt_msg { msg = m2; st.adopted += 1; }
    let r = match step_caught(aud, &msg) { Ok(r) => r, Err(e) => { st.panics += 1; st.note(format!("PANIC in Auditor::step on the untampered message ({}): {}", name, e)); None } };
    st.steps += 1; if msg.flush.is_some() { st.flushes += 1; st.kept += (!msg.kept.is_empty()) as usize; }
    if !adopted { if let Some(w) = want { match &r { None => { st.honest_rej += 1; st.note(format!("HONEST MESSAGE REJECTED ({}), epoch {}", name, aud.epoch + 1)); } Some(d) => if !d.same(w) { st.digest_diff += 1; st.note(format!("auditor digest differs from the server's ({}), epoch {}", name, d.epoch)); } } } }
    let js = format!("{{\"msg\":{},\"rust\":{},\"tampered\":[{}]}}", jmsg(&msg, false), r.as_ref().map(|d| jld(d)).unwrap_or("null".into()), tam.join(","));
    if msg.flush.is_some() && r.is_some() { *saved = Some(msg); }
    js
}
/// Epoch messages of honest servers (lags, labels that share an index address) and of a server that chooses freely what its flushes
/// insert, each with alternatives and tampered variants and the Rust auditor's answers, in the layout of `ledgerauditexport`.
/// usage: reviewi laudit FILE [SEED] [EPOCHS] [Q] [TAMPERS_PER_STEP]
pub fn laudit(a: &[String]) {
    let file = a[0].clone(); let arg = |k: usize, d: usize| a.get(k).and_then(|s| s.parse::<usize>().ok()).unwrap_or(d);
    let (seed, epochs, q, ntam) = (arg(1, 1) as u64, arg(2, 14), arg(3, 2), arg(4, 10));
    table::LIMBS.store(1, Relaxed); quiet_hook();
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    // optional arguments RHO A J0 G B TB: a fixed parameter set
    let (p, tb) = if a.len() >= 11 { (Params { rho: arg(5, 1), a: arg(6, 1), j0: arg(7, 0), g: arg(8, 1), q, b: arg(9, 2) }, arg(10, 40)) } else { loop {
        let p = Params { rho: 1 + rng.below(3), a: 1 + rng.below(3), j0: rng.below(4), g: 2 + rng.below(5), q, b: [2usize, 3, 4, 4, 8][rng.below(5)] };
        let tb = [33usize, 34, 40, 62][rng.below(4)];
        if !ledger::params_ok(&p, tb, 0) || p.dlog(p.g - 1) > 13 || (p.b << p.j(p.g - 1)) < 640 { continue; }
        break (p, tb);
    } };
    assert!(ledger::params_ok(&p, tb, 0), "parameters refused by ledger::params_ok");
    let cap_idx = ((p.b << p.j(p.g - 1)) / 4).min(arg(11, usize::MAX)); let per = (cap_idx * 3 / 4 / epochs.max(1)).clamp(1, 14); let mask = (1u64 << tb) - 1;
    let mut st = LStats::default(); let mut runs: Vec<String> = Vec::new();
    // labels whose tags agree in all address bits the index uses: they share a slot at every level
    let amask = (1u64 << p.j(p.g - 1).min(12)) - 1; let want_addr = ledger::tag_of(&ledger::label_hash(b"pool-0"), tb) & amask;
    let pool: Vec<Vec<u8>> = (0u64..).map(|i| format!("pool-{}", i).into_bytes()).filter(|l| ledger::tag_of(&ledger::label_hash(l), tb) & amask == want_addr).take(3 * p.b * p.g).collect();
    for kind in 0..5usize {
        let logb = if kind == 4 { 0 } else { [0usize, 1, 2, 4][rng.below(4)] }; let cap = ledger::max_pending(logb);
        let mut aud = Auditor::new(p, tb, logb); let mut steps: Vec<String> = Vec::new(); let mut saved: Option<EpochMsg> = None;
        let name;
        if kind < 2 {
            let lag = rng.below(4) as u64; let m = if kind == 1 { 2 + rng.below(6) } else { per * (1 + rng.below(3)) }.min(cap.saturating_sub(per * (lag as usize + 2))).max(1);
            let adopt = kind == 0 && rng.below(2) == 0;
            name = format!("honest server: lag {} flush threshold {} bucket bits {}{}{}", lag, m, logb, if kind == 1 { ", labels that share an index address" } else { "" }, if adopt { ", some accepted variants adopted" } else { "" });
            let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut used = 0usize; let mut synced = true;
            for ep in 0..epochs {
                let n = match rng.below(8) { 0 => 0, 1 => 1, 2 => per * 2, _ => per };
                if srv.index.count() + srv.list.len() + n + 2 > cap_idx || srv.list.len() + n > cap { break; }
                let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| { let l = if kind == 1 && k % 3 != 2 && used < pool.len() { used += 1; pool[used - 1].clone() } else if rng.below(6) == 0 { format!("rep-{}", rng.below(4)).into_bytes() } else { format!("k{}-{}-{}", kind, ep, k).into_bytes() }; (l, b"v".to_vec()) }).collect();
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let msg = srv.append(&items); (msg, srv.digest()) }));
                let (msg, dg) = match r { Ok(x) => x, Err(e) => { st.panics += 1; st.note(format!("HONEST SERVER PANICKED ({}): {} at {}", name, panic_msg(&e), last_at())); break; } };
                let adopted0 = st.adopted;
                steps.push(lstep(&mut st, &mut rng, &mut aud, msg, Vec::new(), if synced { Some(&dg) } else { None }, &mut saved, ntam, adopt, &name));
                if st.adopted != adopted0 { synced = false; }
            }
        } else {
            name = format!("server that chooses what a flush inserts{}: bucket bits {}", if kind == 4 { " (pending table driven to its cap)" } else { "" }, logb);
            let mut adv = Adv::new(p, tb, logb); adv.suffix = rng.below(4) != 0; if kind == 3 { adv.index.flat = rng.below(2) == 0; adv.index.incremental = rng.below(2) == 0; }
            let hot: Vec<u64> = (0..4).map(|_| rng.next() & mask).collect();
            let mk_tags = |rng: &mut Rng, n: usize| -> Vec<u64> { (0..n).map(|_| match rng.below(10) { 0 => hot[rng.below(4)], 1 => (hot[0] & 0xFFFF_FFFF) | ((rng.next() & mask) >> 32 << 32), 2 => (hot[1] & amask) | ((rng.next() & mask) & !amask), 3 => [0, mask, mask - 1, 1][rng.below(4)], _ => rng.next() & mask }).collect() };
            // a flush set: positions among the pending ones (old and new), at most what the index can still take
            let mk_set = |rng: &mut Rng, adv: &Adv, newpos: &[u64], style: usize| -> Option<HashSet<u64>> {
                let room = cap_idx.saturating_sub(adv.index.count() + 2); let old: Vec<u64> = adv.list.iter().map(|x| x.1).collect(); let all: Vec<u64> = old.iter().chain(newpos.iter()).cloned().collect();
                let mut v: Vec<u64> = match style { 0 => return None, 1 => all.clone(), 2 => newpos.to_vec(), 3 => old.clone(), 4 => all.iter().cloned().filter(|_| rng.below(2) == 0).collect(), 5 => if all.is_empty() { vec![] } else { vec![all[rng.below(all.len())]] }, 6 => all.iter().skip(1).cloned().collect(), _ => all.iter().rev().take(1 + rng.below(3)).cloned().collect() };
                v.truncate(room); if v.is_empty() { None } else { Some(v.into_iter().collect()) }
            };
            for ep in 0..epochs {
                if adv.index.count() + adv.list.len() + 2 * per + 2 > cap_idx { break; }
                let s = adv.mmr.size() as u64;
                let (n, style): (usize, usize) = if kind == 4 {
                    // fill the pending table to exactly its cap, then flush just enough
                    let free = cap - adv.list.len().min(cap); if free > 0 { (free.min(16), 0) } else { (1 + rng.below(4), 9) }
                } else { ([0usize, 1, 2, per, per, per][rng.below(6)], rng.below(8)) };
                let tags = mk_tags(&mut rng, n); let newpos: Vec<u64> = (s..s + n as u64).collect();
                let set = if style == 9 { let k = n + rng.below(3); Some(adv.list.iter().map(|x| x.1).take(k).collect::<HashSet<u64>>()) } else { mk_set(&mut rng, &adv, &newpos, style) };
                // alternatives: other choices from the same state
                let mut alts = Vec::new();
                for alt_i in 0..3 {
                    let mut b2 = adv.clone();
                    let (tags2, set2, what): (Vec<u64>, Option<HashSet<u64>>, String) = if kind == 4 {
                        match alt_i { 0 => (tags.clone(), None, "alternative: the same tags without a flush".to_string()),
                                      1 => { let k = n.saturating_sub(1); (tags.clone(), if k == 0 { None } else { Some(adv.list.iter().map(|x| x.1).take(k).collect()) }, format!("alternative: a flush of the {} oldest pending tags", k)) }
                                      _ => { let mut t2 = tags.clone(); t2.push(rng.next() & mask); (t2, set.clone(), "alternative: one more tag".to_string()) } }
                    } else { let st2 = rng.below(8); let n2 = if alt_i == 0 { n } else { [0usize, 1, per][rng.below(3)] }; let t2 = if alt_i == 0 { tags.clone() } else { mk_tags(&mut rng, n2) }; let np2: Vec<u64> = (s..s + n2 as u64).collect();
                             let set2 = mk_set(&mut rng, &adv, &np2, st2); (t2, set2, format!("alternative: {} tags, flush choice {}", n2, st2)) };
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let (m2, ins) = b2.step(&mut Rng(rng.0 ^ 0x55), &tags2, set2.as_ref()); (m2, b2) }));
                    if let Ok((m2, b2)) = r { let exp = b2.list.len() <= cap; alts.push((format!("{} (flush published: {}, kept {})", what, m2.flush.is_some(), m2.kept.len()), m2, Some(b2.digest()), exp)); }
                }
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut b2 = adv.clone(); let (m, ins) = b2.step(&mut Rng(rng.0 ^ 0xAA), &tags, set.as_ref()); (m, b2) }));
                let (msg, b2) = match r { Ok(x) => x, Err(e) => { st.note(format!("prover stopped ({}): {} at {}", name, panic_msg(&e), last_at())); break; } };
                if b2.list.len() > cap {
                    // the real message would be rejected: record it as an alternative and send a flush of everything instead
                    alts.push(("alternative: pending table above its cap".to_string(), msg, Some(b2.digest()), false));
                    let all: HashSet<u64> = adv.list.iter().map(|x| x.1).chain(newpos.iter().cloned()).take(cap_idx.saturating_sub(adv.index.count() + 2)).collect();
                    let mut b3 = adv.clone(); let (m3, _) = b3.step(&mut Rng(rng.0 ^ 0xAA), &tags, Some(&all)); if b3.list.len() > cap { break; }
                    let dg = b3.digest(); adv = b3; steps.push(lstep(&mut st, &mut rng, &mut aud, m3, alts, Some(&dg), &mut saved, ntam, false, &name));
                } else { let dg = b2.digest(); adv = b2; steps.push(lstep(&mut st, &mut rng, &mut aud, msg, alts, Some(&dg), &mut saved, ntam, false, &name)); }
            }
        }
        runs.push(format!("{{\"name\":\"{}\",\"logb\":{},\"steps\":[\n{}\n]}}", name, logb, steps.join(",\n")));
    }
    let _ = std::panic::take_hook(); table::LIMBS.store(4, Relaxed);
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"q\":{},\"b\":{},\"tb\":{},\"max_blocks_log\":{},\"runs\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.g, p.q, p.b, tb, ledger::MAX_BLOCKS_LOG.load(Relaxed), runs.join(",\n"));
    std::fs::write(&file, out).expect("write");
    println!("laudit seed {}: {:?} tb={} | epoch messages={} (flushes {}, with kept positions {}) | alternatives tried={} accepted={} with an unexpected verdict={} | tampered tried={} accepted={} | adopted variants={} | honest messages rejected={} | digests differing from the server's={} | state changed by a rejected message={} | panics={} | changed messages accepted with the same resulting state (second encodings)={}",
        seed, p, tb, st.steps, st.flushes, st.kept, st.alt, st.alt_acc, st.alt_unexpected, st.tam, st.tam_acc, st.adopted, st.honest_rej, st.digest_diff, st.state_changed, st.panics, st.second);
    if std::env::var("REVIEWH_KINDS").is_ok() { for (k, (n, ok)) in &st.by_kind { println!("laudit:   {:<90} tried={:<5} accepted={}", k, n, ok); } }
    if let Some(f) = &st.first { println!("laudit: FIRST PROBLEM: {}", f); }
}

// ---------------------------------------------------------------------------------------------------------------- 5. the space of flush messages from one state
/// From one auditor state: (A) a flush of every non-empty subset of the pending tags (each with its own proof) must be accepted with
/// the server's digest, and different subsets must give different digests; (B) for one such flush proof, every pair (cut, kept) with
/// kept a subset of the positions 0..N+1 is tried: exactly one may be accepted.
/// usage: reviewi cutspace [TRIALS] [SEED]
pub fn cutspace(a: &[String]) {
    let trials: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(6); let seed: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    table::LIMBS.store(1, Relaxed); quiet_hook();
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1);
    let (mut sub, mut sub_acc, mut sub_bad, mut same_digest, mut pairs, mut pairs_acc, mut pairs_bad, mut panics, mut perm, mut perm_acc) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize); let mut first: Option<String> = None;
    for trial in 0..trials {
        let p = Params { rho: 1 + rng.below(2), a: 1 + rng.below(2), j0: 1 + rng.below(2), g: 4 + rng.below(2), q: 2, b: [2usize, 4][rng.below(2)] }; let tb = [33usize, 40, 62][rng.below(3)]; let logb = rng.below(3); let mask = (1u64 << tb) - 1;
        if (p.b << p.j(p.g - 1)) / 4 < 48 { continue; }                                                // (the honest prover stops at its capacity assert when the tables are this small)
        let mut adv = Adv::new(p, tb, logb); let mut aud = Auditor::new(p, tb, logb);
        // history: a few epochs, some with flushes, leaving 2..5 tags pending
        let pre = rng.below(4);
        for ep in 0..pre { let n = 1 + rng.below(3); let tags: Vec<u64> = (0..n).map(|_| rng.next() & mask).collect(); let s = adv.mmr.size() as u64;
            let set: Option<HashSet<u64>> = if rng.below(2) == 0 { Some(adv.list.iter().map(|x| x.1).chain(s..s + n as u64).filter(|_| rng.below(2) == 0).collect()) } else { None };
            let (m, _) = adv.step(&mut rng, &tags, set.as_ref()); assert!(aud.step(&m).map(|d| d.same(&adv.digest())).unwrap_or(false), "history"); }
        while adv.list.len() < 2 { let tags = vec![rng.next() & mask]; let (m, _) = adv.step(&mut rng, &tags, None); assert!(aud.step(&m).is_some()); }
        if adv.list.len() > 5 { continue; }
        let n = rng.below(4); let tags: Vec<u64> = (0..n).map(|_| if rng.below(4) == 0 && !adv.list.is_empty() { adv.list[0].0 } else { rng.next() & mask }).collect();
        let s = adv.mmr.size() as u64; let pend: Vec<u64> = adv.list.iter().map(|x| x.1).chain(s..s + n as u64).collect(); let np = pend.len(); let nn = s + n as u64;
        // (A) every subset
        let mut digests: HashMap<String, Vec<u64>> = HashMap::new(); let mut sample: Option<(EpochMsg, LDigest)> = None; let pickm = 1 + rng.below((1usize << np) - 1);
        for mset in 1..(1usize << np) {
            let set: HashSet<u64> = (0..np).filter(|i| (mset >> i) & 1 == 1).map(|i| pend[i]).collect();
            let mut b2 = adv.clone(); let (m, ins) = b2.step(&mut Rng(seed ^ trial as u64 ^ 0x1234), &tags, Some(&set)); if m.flush.is_none() { continue; }
            sub += 1; let mut c = aud.clone();
            match step_caught(&mut c, &m) {
                Err(e) => { panics += 1; if first.is_none() { first = Some(format!("PANIC {}", e)); } }
                Ok(None) => { sub_bad += 1; if first.is_none() { first = Some(format!("flush of the subset {:?} of the pending positions {:?} REJECTED (cut {} kept {:?})", ins, pend, m.cut, m.kept)); } }
                Ok(Some(d)) => { sub_acc += 1; if !d.same(&b2.digest()) { sub_bad += 1; if first.is_none() { first = Some("digest differs".into()); } }
                    if let Some(other) = digests.insert(jld(&d), ins.clone()) { if other != ins { same_digest += 1; if first.is_none() { first = Some(format!("two flushes with different inserted sets {:?} and {:?} give one digest", other, ins)); } } } }
            }
            if mset == pickm || sample.is_none() { sample = Some((m, b2.digest())); }
        }
        // (B) every (cut, kept) for one proof
        let (m, dg) = match sample { Some(x) => x, None => continue }; let universe = (nn + 2).min(12) as usize;
        for cut in 0..=nn + 2 { for kmask in 0..(1usize << universe) {
            let kept: Vec<u64> = (0..universe).filter(|i| (kmask >> i) & 1 == 1).map(|i| i as u64).collect();
            let (t, nd) = m.flush.as_ref().unwrap(); let m2 = EpochMsg { tags: m.tags.clone(), roots: m.roots.clone(), flush: Some((copy_t(t), nd.clone())), cut, kept: kept.clone() };
            pairs += 1; let honest = cut == m.cut && kept == m.kept; let mut c = aud.clone();
            match step_caught(&mut c, &m2) {
                Err(e) => { panics += 1; if first.is_none() { first = Some(format!("PANIC {}", e)); } }
                Ok(r) => { if r.is_some() { pairs_acc += 1; } if r.is_some() != honest { pairs_bad += 1; if first.is_none() { first = Some(format!("(cut {}, kept {:?}) accepted={} for a proof made for (cut {}, kept {:?}); pending {:?}", cut, kept, r.is_some(), m.cut, m.kept, pend)); } } }
            }
        } }
        // the honest kept list in another order or with a repeated position
        if m.kept.len() >= 1 { for v in 0..6 { let mut kept = m.kept.clone(); match v { 0 => kept.reverse(), 1 => { let x = kept[0]; kept.push(x); } 2 => { let x = kept[0]; kept.insert(0, x); } 3 => { kept.rotate_left(1); } 4 => { let x = *kept.last().unwrap(); kept.push(x); } _ => { kept.sort_unstable_by(|a, b| b.cmp(a)); } }
            if kept == m.kept { continue; } let (t, nd) = m.flush.as_ref().unwrap(); let m2 = EpochMsg { tags: m.tags.clone(), roots: m.roots.clone(), flush: Some((copy_t(t), nd.clone())), cut: m.cut, kept };
            perm += 1; if aud.clone().step(&m2).is_some() { perm_acc += 1; if first.is_none() { first = Some(format!("kept list {:?} accepted in place of {:?}", m2.kept, m.kept)); } } } }
    }
    let _ = std::panic::take_hook(); table::LIMBS.store(4, Relaxed);
    println!("cutspace: flushes of every subset of the pending tags: {} published, {} accepted with the server's digest, {} rejected or with another digest, {} pairs of different subsets with one digest | every (cut, kept) for one proof: tried={} accepted={} (one per state expected), wrong verdicts={} | kept list reordered or with repeats: tried={} accepted={} | panics={}", sub, sub_acc, sub_bad, same_digest, pairs, pairs_acc, pairs_bad, perm, perm_acc, panics);
    if let Some(f) = first { println!("cutspace: FIRST PROBLEM: {}", f); }
}

// ---------------------------------------------------------------------------------------------------------------- 6. honest runs at the edges of the parameter gate
/// (parameters, name, largest number of entries a run puts into the index: keeps the occupied levels small where the top level is huge)
fn edge_sets_big() -> Vec<(Params, &'static str, usize)> { vec![
    (Params { rho: 1, a: 1, j0: 0, g: 32, q: 2, b: 2 }, "32 levels, arity 2, top domain 2^32 (only the low levels are used)", 600),
    (Params { rho: 1, a: 1, j0: 0, g: 32, q: 1, b: 4 }, "32 levels, four cells", 900),
    (Params { rho: 2, a: 2, j0: 0, g: 16, q: 2, b: 3 }, "16 levels, arity 4, top domain 2^32", 700),
    (Params { rho: 4, a: 7, j0: 0, g: 5, q: 2, b: 4 }, "arity 2^7, 5 levels, top domain 2^32 (levels 0 and 1 used)", 100),
    (Params { rho: 1, a: 7, j0: 3, g: 5, q: 1, b: 2 }, "arity 2^7, j0 = 3, top domain 2^32", 200),
    (Params { rho: 10, a: 1, j0: 1, g: 3, q: 300, b: 2 }, "rate 2^-10, 300 queries", 12),
] }
fn edge_sets() -> Vec<(Params, &'static str)> { vec![
    (Params { rho: 1, a: 1, j0: 8, g: 1, q: 1, b: 2 }, "one level"),
    (Params { rho: 2, a: 1, j0: 6, g: 1, q: 2, b: 4 }, "one level, four cells"),
    (Params { rho: 2, a: 7, j0: 1, g: 2, q: 2, b: 4 }, "fold arity 2^7"),
    (Params { rho: 1, a: 6, j0: 0, g: 2, q: 1, b: 8 }, "fold arity 2^6, one slot at level 0"),
    (Params { rho: 5, a: 2, j0: 2, g: 3, q: 2, b: 4 }, "rate 2^-5"),
    (Params { rho: 1, a: 1, j0: 0, g: 9, q: 2, b: 4 }, "nine levels, arity 2"),
    (Params { rho: 1, a: 2, j0: 0, g: 2, q: 1, b: 256 }, "256 cells per slot"),
    (Params { rho: 1, a: 1, j0: 0, g: 5, q: 3, b: 32 }, "32 cells per slot"),
    (Params { rho: 3, a: 2, j0: 3, g: 6, q: 2, b: 2 }, "two cells per slot"),
    (Params { rho: 2, a: 3, j0: 0, g: 4, q: 2, b: 3 }, "three cells per slot, one slot at level 0"),
    (Params { rho: 1, a: 4, j0: 1, g: 3, q: 1, b: 2 }, "fold arity 2^4, two cells"),
    (Params { rho: 1, a: 5, j0: 3, g: 2, q: 1, b: 5 }, "fold arity 2^5, five cells"),
] }
/// Honest ledger runs and honest dictionary runs with parameter sets at the edges of the gate (one level, large arity, many cells,
/// two cells, one slot at level 0), every lag 0..3, empty epochs, labels with many versions, labels sharing an index address.
/// Every message must be accepted with the server's digest (a message that would put the pending table above its cap is counted
/// apart), histories must be complete, transitions, skip proofs and full audits of the dictionary must be accepted; no panics.
/// usage: reviewi honest [RUNS_PER_SET] [EPOCHS] [SEED0]
pub fn honest(a: &[String]) {
    let reps: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(4); let epochs: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(24); let seed0: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    quiet_hook(); let mut bad: Vec<String> = Vec::new(); let mut panics: BTreeMap<String, (usize, String)> = BTreeMap::new();
    let (mut runs, mut eps, mut flushes, mut kept, mut rej, mut capstop, mut differ, mut lk, mut lkbad, mut full) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    table::LIMBS.store(1, Relaxed);
    let big = a.get(3).map(|s| s == "big").unwrap_or(false);
    let sets: Vec<(Params, &'static str, usize)> = if big { edge_sets_big() } else { edge_sets().into_iter().map(|(p, n)| (p, n, usize::MAX)).collect() };
    for (si, (p, pname, maxn)) in sets.clone().into_iter().enumerate() { for rep in 0..reps {
        let mut rng = Rng(0xA24BAED4963EE407u64.wrapping_mul(seed0 + (si * 1000 + rep) as u64) | 1);
        let tb = [33usize, 62, 34 + rng.below(28)][rng.below(3)]; let logb = [0usize, 1, 3, 6][rng.below(4)]; let lag = (rep % 4) as u64; let m = [1usize, 2, 5, 20, 60][rng.below(5)]; let collide = rng.below(3) == 0;
        let cap_idx = ((p.b << p.j(p.g - 1)) / 4).min(maxn); let cap = ledger::max_pending(logb);
        let desc = format!("{} {:?} tb={} logb={} m={} lag={} collide={}", pname, p, tb, logb, m, lag, collide); runs += 1;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb);
            let mut truth: HashMap<Vec<u8>, Vec<(u64, Vec<u8>)>> = HashMap::new(); let mut labels: Vec<Vec<u8>> = Vec::new(); let mut fresh = 0u64;
            let amask = (1u64 << p.j(p.g - 1).min(10)) - 1; let ctarget = ledger::tag_of(&ledger::label_hash(format!("ct{}", si).as_bytes()), tb) & amask;
            let mut out = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, None::<String>);
            for ep in 1..=epochs as u64 {
                let n = match rng.below(8) { 0 => 0, 1 => 1, 2 => 2, 3 => cap_idx / 6, _ => rng.below(cap_idx / 12 + 2) };
                if srv.index.count() + srv.list.len() + n + 1 > cap_idx { out.8 += 1; break; }
                let mut items = Vec::new();
                for _ in 0..n {
                    let l = if !labels.is_empty() && rng.below(3) == 0 { labels[rng.below(labels.len().min(3))].clone() } else {
                        let mut l; loop { fresh += 1; l = format!("H{}-{}-{}", si, rep, fresh).into_bytes(); if !(collide && rng.below(2) == 0) || ledger::tag_of(&ledger::label_hash(&l), tb) & amask == ctarget { break; } }
                        labels.push(l.clone()); l };
                    items.push((l, format!("v{}-{}", ep, rng.next()).into_bytes()));
                }
                let pend_before = aud.list.len(); let msg = srv.append(&items); out.0 += 1;
                for (l, v) in &items { truth.entry(l.clone()).or_default().push((ep, v.clone())); }
                if msg.flush.is_some() { out.1 += 1; out.2 += msg.kept.len(); }
                let over = if msg.flush.is_some() { srv.list.len() > cap } else { pend_before + n > cap };
                match aud.step(&msg).map(|d| d.same(&srv.digest())) {
                    None => { if over { out.4 += 1; } else { out.3 += 1; out.9 = Some(format!("epoch {}: honest message REJECTED (flush={} cut={} kept={} pending before={} new tags={} cap={})", ep, msg.flush.is_some(), msg.cut, msg.kept.len(), pend_before, n, cap)); } return out; }
                    Some(false) => { out.5 += 1; out.9 = Some(format!("epoch {}: accepted but the auditor's digest differs from the server's", ep)); return out; }
                    Some(true) => { if over { out.3 += 1; out.9 = Some(format!("epoch {}: a message that leaves {} tags pending (cap {}) was accepted", ep, srv.list.len(), cap)); return out; } }
                }
                let dg = srv.digest();
                for _ in 0..3 { if labels.is_empty() { break; } let l = labels[rng.below(labels.len().min(8))].clone();
                    let hist: Vec<(u64, [u8; 32])> = truth.get(&l).map(|v| v.iter().rev().map(|(e, x)| (*e, ledger::value_hash(x))).collect()).unwrap_or_default();
                    let got = ledger::verify_lookup(&p, tb, logb, &dg, &l, &srv.lookup(&l, true), true).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>());
                    out.6 += 1; if got != Some(hist) { out.7 += 1; if out.9.is_none() { out.9 = Some(format!("epoch {}: history of a label wrong or rejected (accepted: {})", ep, got.is_some())); } } }
            }
            out
        }));
        match res {
            Ok((e, fl, ks, r, cs, df, l, lb, fu, first)) => { eps += e; flushes += fl; kept += ks; rej += r; capstop += cs; differ += df; lk += l; lkbad += lb; full += fu; if let Some(f) = first { if bad.len() < 14 { bad.push(format!("ledger, {} | {}", desc, f)); } } }
            Err(e) => { let msg = format!("{} at {}", panic_msg(&e), last_at()); let ent = panics.entry(msg).or_insert((0, format!("ledger, {}", desc))); ent.0 += 1; }
        }
    } }
    println!("honest (ledger): {} runs over {} parameter sets, {} epochs: flushes={} (tags left pending by them: {}) | honest messages rejected (not for the cap)={} | runs stopped because the pending table would exceed its cap={} | digests differ={} | history lookups={} wrong={} | runs that reached the index capacity={}", runs, sets.len(), eps, flushes, kept, rej, capstop, differ, lk, lkbad, full);
    // the dictionary with the same parameter sets
    table::LIMBS.store(4, Relaxed);
    let (mut druns, mut trans, mut trej, mut quiet, mut dlk, mut dlkbad, mut spans, mut spans_rej, mut audits, mut audits_rej) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    for (si, (p, pname, maxn)) in sets.clone().into_iter().enumerate() { for rep in 0..reps.min(3) {
        let mut rng = Rng(0x9FB21C651E98DF25u64.wrapping_mul(seed0 + (si * 1000 + rep) as u64) | 1); let suffix = rep % 2 == 0; let desc = format!("{} {:?} suffix={}", pname, p, suffix); druns += 1;
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut snaps, mut digs): (Vec<Dict>, Vec<Digest>) = (Vec::new(), Vec::new()); let cap = d.cap(p.g - 1).min(maxn);
            let mut truth: HashMap<Vec<u8>, Vec<u64>> = HashMap::new(); let mut labels: Vec<Vec<u8>> = Vec::new(); let mut out = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize, None::<String>);
            for ep in 1..=epochs.min(16) {
                let room = cap.saturating_sub(d.count() + 1); let n = (match rng.below(8) { 0..=2 => 0, 3 => 1, 4 => 2, _ => rng.below(cap / 10 + 2) }).min(room);
                let mut items = Vec::new();
                for k in 0..n { let l = if !labels.is_empty() && rng.below(4) == 0 { labels[rng.below(labels.len())].clone() } else { let l = format!("d{}-{}-{}-{}", si, rep, ep, k).into_bytes(); labels.push(l.clone()); l }; items.push((l, format!("v{}", ep).into_bytes())); }
                let before = prev.as_ref().map(crate::jdigest);
                let t = match d.try_append(&items, suffix) { Some(t) => t, None => {      // the batch cannot be placed (one address full at every level): refused, dictionary unchanged
                    DICT_REFUSED.fetch_add(1, Relaxed);
                    if before.is_some() && before != Some(crate::jdigest(&d.digest())) && out.9.is_none() { out.9 = Some(format!("epoch {}: a refused batch changed the dictionary", ep)); }
                    break } };
                let dg = d.digest(); out.0 += 1; if n == 0 { out.2 += 1; }
                for (l, _) in &items { truth.entry(l.clone()).or_default().push(ep as u64); }
                if !dict::verify_transition(&p, prev.as_ref(), &dg, &t) { out.1 += 1; if out.9.is_none() { out.9 = Some(format!("epoch {} ({} updates, target {}, audit start {} full {}): honest transition REJECTED", ep, n, t.target, t.audit.start, t.audit.full)); } }
                for _ in 0..3 { let l = if labels.is_empty() || rng.below(5) == 0 { format!("absent{}", rng.next()).into_bytes() } else { labels[rng.below(labels.len())].clone() };
                    let want = truth.get(&l).cloned().unwrap_or_default(); let got = dict::verify_lookup(&p, &dg, &l, &d.lookup(&l)).map(|h| h.iter().map(|x| x.epoch).collect::<Vec<_>>());
                    out.3 += 1; if got != Some(want) { out.4 += 1; if out.9.is_none() { out.9 = Some(format!("epoch {}: lookup wrong or rejected", ep)); } } }
                snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg);
            }
            // skip proofs over aligned dyadic intervals, full audits of single digests
            let ne = digs.len(); let mut len = 1usize;
            while len < ne { let mut s = len; while s + len <= ne {
                let mut later = snaps[s + len - 1].clone(); later.strict = true; let sp = later.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[s + len - 1]), false); out.5 += 1;
                if !dict::verify_span(&p, &digs[s - 1], &digs[s + len - 1], &sp) { out.6 += 1; if out.9.is_none() { out.9 = Some(format!("honest skip proof over ({}, {}] REJECTED", s, s + len)); } }
                s += len; } len *= 2; }
            for e in [1usize, ne / 2, ne] { if e == 0 || e > ne { continue; } let mut x = snaps[e - 1].clone(); x.strict = true; x.rebuild_chain(None); let top = digs[e - 1].top().unwrap();
                if x.digest().fin != digs[e - 1].fin || x.digest().groots != digs[e - 1].groots { if out.9.is_none() { out.9 = Some(format!("chain rebuilt from scratch at epoch {} differs from the incremental one", e)); } out.8 += 1; continue; }
                let au = x.audit(top, true); out.7 += 1; if !dict::verify_full_audit(&p, &digs[e - 1], &au) { out.8 += 1; if out.9.is_none() { out.9 = Some(format!("honest full audit at epoch {} REJECTED", e)); } } }
            out
        }));
        match res {
            Ok((t, r, qe, l, lb, sp, spr, au, aur, first)) => { trans += t; trej += r; quiet += qe; dlk += l; dlkbad += lb; spans += sp; spans_rej += spr; audits += au; audits_rej += aur; if let Some(f) = first { if bad.len() < 14 { bad.push(format!("dictionary, {} | {}", desc, f)); } } }
            Err(e) => { let msg = format!("{} at {}", panic_msg(&e), last_at()); let ent = panics.entry(msg).or_insert((0, String::new())); ent.0 += 1; if ent.0 <= 8 { ent.1 += &format!(" || dictionary, {}", desc); } }
        }
    } }
    let _ = std::panic::take_hook();
    println!("honest (dictionary): {} runs: transitions={} (without updates {}) rejected={} | lookups={} wrong={} | skip proofs={} rejected={} | full audits={} rejected or chain differs={} | runs ended by a batch that could not be placed (refused, dictionary unchanged)={}", druns, trans, quiet, trej, dlk, dlkbad, spans, spans_rej, audits, audits_rej, DICT_REFUSED.load(Relaxed));
    for b in &bad { println!("honest: FAILURE {}", b); }
    for (m, (n, first)) in &panics { println!("honest: PANIC in {} runs: {:?}; first: {}", n, m, first); }
}

// ---------------------------------------------------------------------------------------------------------------- 7. digests in transitions, flushes, skip proofs and full audits
fn weird(rng: &mut Rng, g: usize) -> usize { let c = [0usize, 1, 2, 3, g.wrapping_sub(1), g, g + 1, 31, 32, 33, 63, 64, 65, 255, 256, 1 << 20, 1 << 40, usize::MAX, usize::MAX - 1, usize::MAX / 2]; c[rng.below(c.len())] }
fn noncanon(v: u64) -> u64 { if v < u64::MAX - gf::P { v + gf::P } else { gf::P } }
/// One change to a digest.  `donor`: another digest of the same run.
fn mut_dg(rng: &mut Rng, d: &mut Digest, donor: &Digest) -> String {
    let g = d.roots.len(); let top = d.top().unwrap_or(0); let present: Vec<usize> = (0..g).filter(|i| d.roots[*i].is_some()).collect(); let e = d.epoch;
    match rng.below(26) {
        0 => { d.epoch = [0u64, 1, gf::P - 1, gf::P, gf::P + 1, u64::MAX, e.wrapping_add(1), e.wrapping_sub(1), e.wrapping_add(1 << rng.below(45)), e.wrapping_mul(2), 1 << 40, 1 << 41][rng.below(12)]; format!("epoch {} -> {}", e, d.epoch) }
        1 => { if g == 0 { return "nothing".into(); } let i = rng.below(g); if d.roots[i].is_some() { d.roots[i] = None; if i < d.pins.len() { d.pins[i] = None; } } else { d.roots[i] = Some([3u8; 32]); if i < d.pins.len() { d.pins[i] = Some(E::ONE); } } format!("level {}: table switched between present and absent (root and pin)", i) }
        2 => { if g == 0 { return "nothing".into(); } let i = rng.below(g); d.roots[i] = match d.roots[i] { Some(_) => None, None => Some([3u8; 32]) }; format!("level {}: root alone switched between present and absent", i) }
        3 => { if d.pins.is_empty() { return "nothing".into(); } let i = rng.below(d.pins.len()); d.pins[i] = match d.pins[i] { Some(_) => None, None => Some(E::ONE) }; format!("level {}: pin alone switched between present and absent", i) }
        4 => { if present.is_empty() { return "nothing".into(); } let i = present[rng.below(present.len())]; if i >= d.pins.len() { return "nothing".into(); } d.pins[i] = d.pins[i].map(|v| v.add(E::ONE)); format!("level {}: pin changed", i) }
        5 => { if present.is_empty() { return "nothing".into(); } let i = present[rng.below(present.len())]; if i >= d.pins.len() { return "nothing".into(); } let k = rng.below(3); d.pins[i] = d.pins[i].map(|mut v| { v.0[k] = noncanon(v.0[k]); v }); format!("level {}: second encoding of the pin", i) }
        6 => { if d.groots.is_empty() { return "nothing".into(); } d.groots[0] = [1u8; 32]; "unused chain root of layer 0 set".into() }
        7 => { if d.groots.len() < 2 { return "nothing".into(); } let i = 1 + rng.below(d.groots.len() - 1); d.groots[i][3] ^= 1; format!("chain root of layer {} changed", i) }
        8 => { if d.lpins.is_empty() { return "nothing".into(); } d.lpins[0] = [E([gf::P, 0, 0]), E::ONE, E([0, 0, gf::P])][rng.below(3)]; "unused layer pin of layer 0 set (or written as p)".into() }
        9 => { if d.lpins.len() < 2 { return "nothing".into(); } let i = 1 + rng.below(d.lpins.len() - 1); if rng.below(2) == 0 { d.lpins[i] = d.lpins[i].add(E::ONE); format!("layer pin {} changed", i) } else { let k = rng.below(3); d.lpins[i].0[k] = noncanon(d.lpins[i].0[k]); format!("second encoding of layer pin {}", i) } }
        10 => { if d.fin.is_empty() { return "nothing".into(); } let j = rng.below(d.fin.len()); if rng.below(2) == 0 { d.fin[j].0[rng.below(3)] ^= 1; "final polynomial changed".into() } else { let k = rng.below(3); d.fin[j].0[k] = noncanon(d.fin[j].0[k]); "second encoding of a coefficient of the final polynomial".into() } }
        11 => { match rng.below(4) { 0 => { d.roots.push(None); d.pins.push(None); } 1 => { d.roots.pop(); d.pins.pop(); } 2 => { d.roots.push(None); } _ => { d.pins.pop(); } } "number of levels changed".into() }
        12 => { match rng.below(4) { 0 => { d.groots.push([0u8; 32]); d.lpins.push(E::ZERO); } 1 => { d.groots.pop(); d.lpins.pop(); } 2 => { d.groots.push([0u8; 32]); } _ => { d.lpins.pop(); } } "number of chain layers changed".into() }
        13 => { match rng.below(3) { 0 => { d.fin.push(E::ZERO); } 1 => { d.fin.pop(); } _ => { let x = d.fin.clone(); d.fin.extend(x); } } "length of the final polynomial changed".into() }
        14 => { *d = donor.clone(); "replaced by the digest of another epoch".into() }
        15 => { d.groots = donor.groots.clone(); d.lpins = donor.lpins.clone(); d.fin = donor.fin.clone(); "chain fields taken from the digest of another epoch".into() }
        16 => { d.roots = donor.roots.clone(); d.pins = donor.pins.clone(); "tables taken from the digest of another epoch".into() }
        17 => { if g < 2 { return "nothing".into(); } let (i, j) = (rng.below(g), rng.below(g)); d.roots.swap(i, j); if d.pins.len() == g { d.pins.swap(i, j); } format!("levels {} and {} exchanged", i, j) }
        18 => { d.epoch = donor.epoch; "epoch number of another digest".into() }
        19 => { d.fin = donor.fin.clone(); "final polynomial of another digest".into() }
        20 => { if present.is_empty() { return "nothing".into(); } let i = present[rng.below(present.len())]; d.roots[i].as_mut().unwrap()[rng.below(32)] ^= 1 << rng.below(8); format!("level {}: root changed", i) }
        21 => { d.lpins.clear(); "layer pins removed".into() }
        22 => { if d.groots.len() < 2 || d.lpins.len() != d.groots.len() { return "nothing".into(); } let i = 1 + rng.below(d.groots.len() - 1); if i < donor.groots.len() && i < donor.lpins.len() { d.groots[i] = donor.groots[i]; d.lpins[i] = donor.lpins[i]; } format!("chain layer {} (root and pin) taken from another digest", i) }
        23 => { if top + 1 >= g || d.pins.len() != g { return "nothing".into(); } d.roots[top + 1] = Some([9u8; 32]); d.pins[top + 1] = Some(E([5, 6, 7])); d.groots.push([4u8; 32]); d.lpins.push(E([1, 2, 3])); "one more table above the top level, with its chain layer".into() }
        24 => { if top == 0 || d.pins.len() != g { return "nothing".into(); } d.roots[top] = None; d.pins[top] = None; d.groots.pop(); d.lpins.pop(); "top table removed, with its chain layer".into() }
        _ => { if present.is_empty() { return "nothing".into(); } let i = present[rng.below(present.len())]; if let Some(r) = donor.roots.get(i).copied().flatten() { if i < d.pins.len() && i < donor.pins.len() { d.roots[i] = Some(r); d.pins[i] = donor.pins[i]; } } format!("level {}: table of another digest", i) }
    }
}
/// names of the fields in which two digests differ; chain layers are split at `start` (the first layer a suffix audit reuses)
fn diff_dg(a: &Digest, b: &Digest, who: &str, start: usize) -> Vec<String> {
    let mut v = Vec::new();
    if a.epoch != b.epoch { v.push(format!("{}.epoch", who)); } if a.roots != b.roots { v.push(format!("{}.roots", who)); } if a.pins != b.pins { v.push(format!("{}.pins", who)); } if a.fin != b.fin { v.push(format!("{}.fin", who)); }
    let n = a.groots.len().max(b.groots.len()).max(a.lpins.len()).max(b.lpins.len());
    let (mut lo, mut hi) = (false, false);
    for i in 0..n { if a.groots.get(i) != b.groots.get(i) || a.lpins.get(i) != b.lpins.get(i) { if i < start { lo = true; } else { hi = true; } } }
    if lo { v.push(format!("{}.chain layers below the audit start", who)); } if hi { v.push(format!("{}.chain layers from the audit start up", who)); }
    v
}
fn jspan(sp: &Span) -> String { format!("{{\"t\":{},\"proof\":{}}}", sp.t, sp.proof.as_ref().map(|m| jmerge(m)).unwrap_or("null".into())) }
fn jaudit(a: &Audit) -> String { format!("{{\"start\":{},\"full\":{},\"paths\":[{}]}}", a.start, a.full, a.paths.iter().map(|x| crate::jpath(x)).collect::<Vec<_>>().join(",")) }
fn copy_audit(a: &Audit) -> Audit { Audit { start: a.start, full: a.full, paths: a.paths.clone(), multi_bytes: a.multi_bytes } }
fn copy_span(s: &Span) -> Span { Span { t: s.t, proof: s.proof.clone() } }
struct TBase { old: Option<Digest>, new: Digest, t: Transition, ext: Option<Vec<Entry>>, name: String }
struct SBase { old: Digest, new: Digest, sp: Span, name: String }
struct ABase { dg: Digest, au: Audit, name: String }
/// Changes to the digests (and to a few fields beside them) of accepted transitions, flushes, skip proofs and full audits.
/// The Rust verifiers must not panic; every case they still accept is listed by kind of change; a sample (and every accepted case)
/// is written with the Rust verdicts for `review_scripts/i/ddiff.py`.
/// usage: reviewi dfuzz FILE [TRIALS] [SEED] [EXPORT_EVERY] [Q] [RHO A J0 G B]
pub fn dfuzz(a: &[String]) {
    let file = a[0].clone(); let arg = |k: usize, d: usize| a.get(k).and_then(|s| s.parse::<usize>().ok()).unwrap_or(d);
    let (trials, seed, every, q) = (arg(1, 20000), arg(2, 1) as u64, arg(3, 25), arg(4, 2));
    let p = Params { rho: arg(5, 2), a: arg(6, 2), j0: arg(7, 2), g: arg(8, 5), q, b: arg(9, 3) }; assert!(p.ok());
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1); quiet_hook();
    let mut lines: Vec<String> = Vec::new(); let mut acc: BTreeMap<String, usize> = BTreeMap::new(); let mut pan: BTreeMap<String, (usize, String)> = BTreeMap::new(); let (mut tried, mut accepted, mut panics) = (0usize, 0usize, 0usize);
    for limbs in [4usize, 1] {
        table::LIMBS.store(limbs, Relaxed);
        // ---- bases
        let (mut tb, mut sb, mut ab): (Vec<TBase>, Vec<SBase>, Vec<ABase>) = (Vec::new(), Vec::new(), Vec::new()); let mut digs: Vec<Digest> = Vec::new();
        if limbs == 4 {
            let sizes = [20usize, 0, 25, 3, 0, 0, 30, 1, 22, 0, 18, 2, 0, 26, 0, 9]; let cap = (p.b << p.j(p.g - 1)) / 4;
            for suffix in [true, false] {
                let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut snaps: Vec<Dict> = Vec::new(); let mut dl: Vec<Digest> = Vec::new();
                for (ep, n) in sizes.iter().enumerate() {
                    let n = (*n).min(cap.saturating_sub(d.count() + 1) / 2); let t = d.append(&crate::review_f::mk("df", ep, n), suffix); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
                    tb.push(TBase { old: prev.clone(), new: dg.clone(), name: format!("dictionary epoch {} ({} updates, {} audit, target {})", ep + 1, n, if t.audit.full { "full" } else { "suffix" }, t.target), t, ext: None });
                    snaps.push(d.snapshot()); dl.push(dg.clone()); prev = Some(dg);
                }
                if suffix {
                    let ne = dl.len(); let mut len = 1usize;
                    while len < ne { let mut s = len; while s + len <= ne { let mut later = snaps[s + len - 1].clone(); later.strict = true; let sp = later.span_prove(&snaps[s - 1], (&dl[s - 1], &dl[s + len - 1]), false); assert!(dict::verify_span(&p, &dl[s - 1], &dl[s + len - 1], &sp));
                        sb.push(SBase { old: dl[s - 1].clone(), new: dl[s + len - 1].clone(), name: format!("skip proof over ({}, {}], level field {}, proof present {}", s, s + len, sp.t, sp.proof.is_some()), sp }); s += len; } len *= 2; }
                    for e in [1usize, 3, 8, 16] { let mut x = snaps[e - 1].clone(); x.strict = true; x.rebuild_chain(None); let top = dl[e - 1].top().unwrap(); let au = x.audit(top, true); assert!(dict::verify_full_audit(&p, &dl[e - 1], &au)); ab.push(ABase { dg: dl[e - 1].clone(), au, name: format!("full audit at epoch {}", e) }); }
                }
                digs.extend(dl);
            }
        } else {
            let pl = Params { b: p.b.max(2), ..p }; let (tbits, logb) = (40usize, 2usize); let mask = (1u64 << tbits) - 1; let cap = (pl.b << pl.j(pl.g - 1)) / 4;
            for suffix in [true, false] {
                let mut adv = Adv::new(pl, tbits, logb); adv.suffix = suffix; let mut aud = Auditor::new(pl, tbits, logb); let mut snaps: Vec<Dict> = Vec::new(); let mut dl: Vec<Digest> = Vec::new();
                for ep in 0..14 {
                    let n = [6usize, 9, 0, 12, 3][ep % 5].min(cap.saturating_sub(adv.index.count() + adv.list.len() + 2) / 2); let tags: Vec<u64> = (0..n).map(|_| rng.next() & mask).collect(); let s = adv.mmr.size() as u64;
                    let set: Option<HashSet<u64>> = if ep % 3 != 1 { Some(adv.list.iter().map(|x| x.1).chain(s..s + n as u64).filter(|_| rng.below(4) != 0).collect()) } else { None };
                    let old = aud.index.clone(); let list0 = aud.list.clone(); let (size0, e0) = (aud.size, aud.epoch);
                    let (m, ins) = adv.step(&mut rng, &tags, set.as_ref()); assert!(aud.step(&m).map(|d| d.same(&adv.digest())).unwrap_or(false));
                    if let Some((t, nd)) = &m.flush {
                        let tg = ledger::ef_decode(&m.tags, tbits).unwrap(); let its: Vec<(u64, u64, u64)> = tg.iter().enumerate().map(|(k, x)| (*x, (size0 + k) as u64, e0 + 1)).collect(); let keep: HashSet<u64> = m.kept.iter().cloned().collect();
                        let ext: Vec<Entry> = list0.iter().chain(its.iter()).filter(|x| x.1 < m.cut && !keep.contains(&x.1)).map(ledger::cell).collect(); assert!(dict::verify_flush(&pl, old.as_ref(), nd, &ext, t));
                        tb.push(TBase { old, new: nd.clone(), t: copy_t(t), ext: Some(ext), name: format!("ledger flush {} ({} audit, target {})", dl.len() + 1, if t.audit.full { "full" } else { "suffix" }, t.target) });
                        snaps.push(adv.index.snapshot()); dl.push(nd.clone());
                    }
                }
                // full audits on the index of the ledger (one limb).  (Skip proofs do not apply to the index: its digests count flushes,
                // its cells carry the epochs of the log, so the range constraint of the inclusion argument does not hold; the honest
                // prover's own check `assert!(ok || !self.strict)` in `span_prove` fails.)
                let ne = dl.len();
                for e in [1usize, ne] { if e == 0 || e > ne { continue; } let mut x = snaps[e - 1].clone(); x.strict = true; x.rebuild_chain(None); let top = dl[e - 1].top().unwrap(); if x.digest().fin != dl[e - 1].fin { continue; } let au = x.audit(top, true); if dict::verify_full_audit(&pl, &dl[e - 1], &au) { ab.push(ABase { dg: dl[e - 1].clone(), au, name: format!("index: full audit after flush {}", e) }); } }
                digs.extend(dl);
            }
        }
        let pv = if limbs == 4 { p } else { Params { b: p.b.max(2), ..p } }; let g = pv.g;
        println!("dfuzz: limbs {}: {} transitions/flushes, {} skip proofs, {} full audits as bases", limbs, tb.len(), sb.len(), ab.len());
        // ---- mutations
        for n in 0..trials / 2 {
            let donor = digs[rng.below(digs.len())].clone();
            match rng.below(10) {
                0..=4 => {
                    let b = &tb[rng.below(tb.len())]; let (mut old, mut new, mut t, mut ext) = (b.old.clone(), b.new.clone(), copy_t(&b.t), b.ext.clone());
                    let before = jcase("x", limbs, g, "", old.as_ref(), &new, &t, ext.as_deref(), "0"); let mut what = Vec::new();
                    for _ in 0..1 + rng.below(2) { what.push(match rng.below(12) {
                        0..=3 => format!("new digest: {}", mut_dg(&mut rng, &mut new, &donor)),
                        4..=7 => match old.as_mut() { Some(o) => format!("old digest: {}", mut_dg(&mut rng, o, &donor)), None => { old = Some(if rng.below(2) == 0 { donor.clone() } else { new.clone() }); "old digest: absent replaced by a digest".into() } },
                        8 => { if old.is_some() && rng.below(2) == 0 { old = None; "old digest removed".into() } else if let Some(o) = old.as_mut() { std::mem::swap(o, &mut new); "old and new digest exchanged".into() } else { "nothing".into() } }
                        9 => { t.target = weird(&mut rng, g); format!("target set to {}", t.target) }
                        10 => { match rng.below(4) { 0 => { t.audit.start = weird(&mut rng, g); "audit start set".into() } 1 => { t.audit.full = !t.audit.full; "audit kind flipped".into() } 2 => { t.batch_logn = weird(&mut rng, g); "batch size set".into() } _ => { t.batch_pin = [E([gf::P, 0, 0]), E::ONE, E([0, gf::P, 0])][rng.below(3)]; "batch pin set".into() } } }
                        _ => match ext.as_mut() { Some(es) => { if es.is_empty() { "nothing".into() } else { let j = rng.below(es.len()); match rng.below(6) { 0 => { es[j].seq = noncanon(es[j].seq); "entry: second encoding of seq".into() } 1 => { es[j].epoch = noncanon(es[j].epoch); "entry: second encoding of the epoch".into() } 2 => { es[j].lh[0] = noncanon(es[j].lh[0]); "entry: second encoding of the tag".into() }
                            3 => { es[j].addr ^= 1 << 31; "entry: top address bit changed".into() } 4 => { es[j].lh[1] = 7; "entry: an unused limb set".into() } _ => { es.swap(0, j); "entries: two exchanged".into() } } } } None => "nothing".into() },
                    }); }
                    let after = jcase("x", limbs, g, "", old.as_ref(), &new, &t, ext.as_deref(), "0"); if after == before { continue; }
                    tried += 1; let what = what.join(" + "); let label = format!("{}: {}", if ext.is_some() { "flush" } else { "transition" }, what);
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match &ext { Some(es) => { let ok = dict::verify_flush(&pv, old.as_ref(), &new, es, &t); (ok, ok) } None => dict::verify_parts(&pv, old.as_ref(), &new, &t) }));
                    match r { Err(e) => { panics += 1; let ent = pan.entry(format!("{} at {}", panic_msg(&e), last_at())).or_insert((0, format!("{}: {}", b.name, what))); ent.0 += 1; }
                        Ok((m, c)) => { if m && c { accepted += 1;
                            let st = if t.audit.full { 0 } else { t.audit.start }; let mut ch = diff_dg(&new, &b.new, "new", usize::MAX);
                            match (&old, &b.old) { (Some(x), Some(y)) => ch.extend(diff_dg(x, y, "old", if t.audit.full { usize::MAX } else { st })), (None, None) => {}, _ => ch.push("old present/absent".into()) }
                            if t.target != b.t.target { ch.push("target".into()); } if t.audit.start != b.t.audit.start { ch.push("audit start".into()); } if t.audit.full != b.t.audit.full { ch.push("audit kind".into()); } if t.batch_logn != b.t.batch_logn { ch.push("batch size".into()); } if t.batch_pin != b.t.batch_pin { ch.push("batch pin".into()); }
                            if ext.as_ref().map(|e| e.iter().map(|x| format!("{:?}", x)).collect::<Vec<_>>()) != b.ext.as_ref().map(|e| e.iter().map(|x| format!("{:?}", x)).collect::<Vec<_>>()) { ch.push("verifier's entries".into()); }
                            *acc.entry(format!("{} with a {} audit, fields that differ from the honest case: {}", if ext.is_some() { "flush" } else { "transition" }, if t.audit.full { "full" } else { "suffix" }, ch.join(", "))).or_insert(0) += 1; }
                            if n % every == 0 || (m && c) { lines.push(format!("{{\"type\":\"case\",\"limbs\":{},\"g\":{},\"case\":{}}}", limbs, g, jcase(if ext.is_some() { "flush" } else { "transition" }, limbs, g, &format!("{}: {}", b.name, what.replace('"', "'")), old.as_ref(), &new, &t, ext.as_deref(), &if ext.is_some() { format!("{}", m && c) } else { format!("[{},{}]", m, c) }))); } } }
                }
                5..=7 => {
                    if sb.is_empty() { continue; } let b = &sb[rng.below(sb.len())]; let (mut old, mut new, mut sp) = (b.old.clone(), b.new.clone(), copy_span(&b.sp));
                    let before = (crate::jdigest(&old), crate::jdigest(&new), jspan(&sp)); let mut what = Vec::new();
                    for _ in 0..1 + rng.below(2) { what.push(match rng.below(12) {
                        0..=3 => format!("later digest: {}", mut_dg(&mut rng, &mut new, &donor)),
                        4..=7 => format!("earlier digest: {}", mut_dg(&mut rng, &mut old, &donor)),
                        8 => { sp.t = weird(&mut rng, g); format!("level field set to {}", sp.t) }
                        9 => { let pairs = [(0u64, 1u64 << 41), (1 << 40, 1 << 41), (0, 1 << 40), (0, 1), (gf::P - 2, gf::P - 1), (gf::P - 1, gf::P), (1 << 41, 1 << 42), (0, 1 << 63), (3, 3), (0, 0), (old.epoch, old.epoch)]; let (x, y) = pairs[rng.below(pairs.len())]; old.epoch = x; new.epoch = y; format!("epoch numbers set to ({}, {})", x, y) }
                        10 => { if sp.proof.is_some() { sp.proof = None; "proof removed".into() } else { sp.proof = sb.iter().find_map(|x| x.sp.proof.clone()); "proof of another interval added".into() } }
                        _ => { std::mem::swap(&mut old, &mut new); "earlier and later digest exchanged".into() }
                    }); }
                    if (crate::jdigest(&old), crate::jdigest(&new), jspan(&sp)) == before { continue; }
                    tried += 1; let what = what.join(" + ");
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_span(&pv, &old, &new, &sp)));
                    match r { Err(e) => { panics += 1; let ent = pan.entry(format!("{} at {}", panic_msg(&e), last_at())).or_insert((0, format!("{}: {}", b.name, what))); ent.0 += 1; }
                        Ok(ok) => { if ok { accepted += 1; let mut ch = diff_dg(&old, &b.old, "earlier", usize::MAX); ch.extend(diff_dg(&new, &b.new, "later", usize::MAX)); if sp.t != b.sp.t { ch.push("level field".into()); } if sp.proof.is_some() != b.sp.proof.is_some() { ch.push("proof present/absent".into()); }
                            *acc.entry(format!("skip proof ({}), fields that differ from the honest case: {}", if b.sp.proof.is_some() { "with a proof" } else { "nothing changed, no proof" }, ch.join(", "))).or_insert(0) += 1; }
                            if n % every == 0 || ok { lines.push(format!("{{\"type\":\"span\",\"limbs\":{},\"g\":{},\"what\":\"{}: {}\",\"old\":{},\"new\":{},\"span\":{},\"rust\":{}}}", limbs, g, b.name, what.replace('"', "'"), crate::jdigest(&old), crate::jdigest(&new), jspan(&sp), ok)); } } }
                }
                _ => {
                    if ab.is_empty() { continue; } let b = &ab[rng.below(ab.len())]; let (mut dg, mut au) = (b.dg.clone(), copy_audit(&b.au)); let before = (crate::jdigest(&dg), jaudit(&au)); let mut what = Vec::new();
                    for _ in 0..1 + rng.below(2) { what.push(match rng.below(8) {
                        0..=4 => format!("digest: {}", mut_dg(&mut rng, &mut dg, &donor)),
                        5 => { au.start = weird(&mut rng, g); "start layer set".into() }
                        6 => { au.full = !au.full; "audit kind flipped".into() }
                        _ => { let np = au.paths.len(); if np >= 2 { au.paths.swap(0, np - 1); } "two paths exchanged".into() }
                    }); }
                    if (crate::jdigest(&dg), jaudit(&au)) == before { continue; }
                    tried += 1; let what = what.join(" + ");
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| dict::verify_full_audit(&pv, &dg, &au)));
                    match r { Err(e) => { panics += 1; let ent = pan.entry(format!("{} at {}", panic_msg(&e), last_at())).or_insert((0, format!("{}: {}", b.name, what))); ent.0 += 1; }
                        Ok(ok) => { if ok { accepted += 1; let mut ch = diff_dg(&dg, &b.dg, "digest", usize::MAX); if au.start != b.au.start { ch.push("start".into()); } if au.full != b.au.full { ch.push("kind".into()); } if jaudit(&au) != jaudit(&b.au) { ch.push("audit".into()); }
                            *acc.entry(format!("full audit, fields that differ from the honest case: {}", ch.join(", "))).or_insert(0) += 1; }
                            if n % every == 0 || ok { lines.push(format!("{{\"type\":\"audit\",\"limbs\":{},\"g\":{},\"what\":\"{}: {}\",\"digest\":{},\"audit\":{},\"rust\":{}}}", limbs, g, b.name, what.replace('"', "'"), crate::jdigest(&dg), jaudit(&au), ok)); } } }
                }
            }
        }
    }
    let _ = std::panic::take_hook(); table::LIMBS.store(4, Relaxed);
    println!("dfuzz seed {} {:?}: mutated cases tried={} | panics of the Rust verifiers={} | still accepted={}", seed, p, tried, panics, accepted);
    for (m, (n, first)) in &pan { println!("dfuzz: PANIC {:?} x{}; first: {}", m, n, first); }
    for (w, n) in &acc { println!("dfuzz: ACCEPTED x{}: {}", n, w); }
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"q\":{},\"b\":{},\"b1\":{},\"items\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.q, p.b, p.b.max(2), lines.join(",\n"));
    std::fs::write(&file, out).expect("write"); println!("dfuzz: wrote {} cases with the Rust verdicts to {}", lines.len(), file);
}

// ---------------------------------------------------------------------------------------------------------------- 8. digest fields that no check reads
/// Deterministic examples: for each verifier, the fields of the digests it is given that can be replaced (by any well-formed value)
/// without changing its verdict.  Writes the cases, with the Rust verdicts, in the layout of `auditexport` (transitions and flushes)
/// so that `python3 verify_audit.py FILE` can be run on them.   usage: reviewi unbound FILE
pub fn unbound(a: &[String]) {
    let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 8, b: 4 }; let one = E::ONE; let mut cases: Vec<String> = Vec::new();
    table::LIMBS.store(4, Relaxed);
    let sizes = [40usize, 40, 40, 5, 0, 40, 3, 40]; let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut snaps, mut digs): (Vec<Dict>, Vec<Digest>) = (Vec::new(), Vec::new()); let mut trs: Vec<(Option<Digest>, Digest, Transition)> = Vec::new();
    for (ep, n) in sizes.iter().enumerate() { let t = d.append(&crate::review_f::mk("ub", ep, *n), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); trs.push((prev.clone(), dg.clone(), t)); snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg); }
    let show = |name: &str, v: bool| println!("unbound: {:<118} accepted={}", name, v);
    // --- transitions: fields of the OLD digest
    for (kind, want_full) in [("suffix", false), ("full", true)] {
        let (old, new, t) = match trs.iter().find(|x| x.0.is_some() && x.2.audit.full == want_full && x.1.top().unwrap() >= 2 && (want_full || x.2.audit.start >= 1)) { Some(x) => x, None => { println!("unbound: no transition with a {} audit in this run", kind); continue; } };
        let old = old.clone().unwrap(); let st = t.audit.start;
        let mut variants: Vec<(String, Digest)> = Vec::new();
        { let mut o = old.clone(); o.fin[0].0[0] ^= 1; variants.push(("old digest: one coefficient of the final polynomial changed".into(), o)); }
        { let mut o = old.clone(); for e in o.fin.iter_mut() { *e = E([1, 2, 3]); } variants.push(("old digest: final polynomial replaced by a constant pattern".into(), o)); }
        if want_full { let mut o = old.clone(); let top = o.top().unwrap(); for i in 1..=top { o.groots[i] = [0xABu8; 32]; o.lpins[i] = E([7, 7, 7]); } variants.push(("old digest: every chain root and layer pin replaced".into(), o)); }
        else {
            if st >= 2 { let mut o = old.clone(); for i in 1..st { o.groots[i] = [0xABu8; 32]; o.lpins[i] = E([7, 7, 7]); } variants.push((format!("old digest: chain roots and layer pins of the layers below the audit start ({}) replaced", st), o)); }
            { let mut o = old.clone(); o.lpins[st] = o.lpins[st].add(one); variants.push((format!("old digest: layer pin of the start layer {} changed (must be rejected)", st), o)); }
        }
        { let mut o = old.clone(); o.epoch -= 1; variants.push(("old digest: epoch lowered by one (must be rejected)".into(), o)); }
        show(&format!("transition with a {} audit (target {}, start {}), intact", kind, t.target, st), dict::verify_transition(&p, Some(&old), new, t));
        cases.push(jcase("transition", 4, p.g, "intact", Some(&old), new, t, None, "[true,true]"));
        for (what, o) in &variants { let (m, c) = dict::verify_parts(&p, Some(o), new, t); show(&format!("transition with a {} audit: {}", kind, what), m && c);
            cases.push(jcase("transition", 4, p.g, &format!("{} audit, {}", kind, what), Some(o), new, t, None, &format!("[{},{}]", m, c))); }
    }
    // --- skip proofs: chain fields of both digests
    { let (s, e) = (4usize, 8usize); let mut later = snaps[e - 1].clone(); later.strict = true; let sp = later.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[e - 1]), false);
      show(&format!("skip proof over ({}, {}], level field {}, intact", s, e, sp.t), dict::verify_span(&p, &digs[s - 1], &digs[e - 1], &sp));
      let scramble = |d: &Digest| { let mut x = d.clone(); let top = x.top().unwrap(); for i in 1..=top { x.groots[i] = [0xCDu8; 32]; x.lpins[i] = E([9, 9, 9]); } for c in x.fin.iter_mut() { *c = E([4, 5, 6]); } x };
      show("skip proof: every chain root, layer pin and the final polynomial of the EARLIER digest replaced", dict::verify_span(&p, &scramble(&digs[s - 1]), &digs[e - 1], &sp));
      show("skip proof: every chain root, layer pin and the final polynomial of the LATER digest replaced", dict::verify_span(&p, &digs[s - 1], &scramble(&digs[e - 1]), &sp));
      show("skip proof: the same in both digests", dict::verify_span(&p, &scramble(&digs[s - 1]), &scramble(&digs[e - 1]), &sp));
      let x = scramble(&digs[e - 1]); let top = x.top().unwrap(); let mut y = later.clone(); y.rebuild_chain(None); let au = y.audit(top, true);
      show("   ... full audit of the later digest with its chain replaced (what the reader must also check; must be rejected)", dict::verify_full_audit(&p, &x, &au));
      show("   ... full audit of the later digest as published", dict::verify_full_audit(&p, &digs[e - 1], &au)); }
    // --- full audit: the epoch number
    { let e = 6usize; let mut x = snaps[e - 1].clone(); x.strict = true; x.rebuild_chain(None); let top = digs[e - 1].top().unwrap(); let au = x.audit(top, true);
      for ep in [6u64, 1, 0, 7, 1 << 40, gf::P - 1, gf::P] { let mut dg = digs[e - 1].clone(); dg.epoch = ep; show(&format!("full audit of the digest of epoch 6 with its epoch field set to {}{}", ep, if ep == gf::P { " (= p, must be rejected)" } else { "" }), dict::verify_full_audit(&p, &dg, &au)); } }
    // --- flush: the pair of epoch numbers
    table::LIMBS.store(1, Relaxed);
    { let pl = Params { g: 6, ..p }; let (tb, logb) = (40usize, 4usize); let mut srv = Ledger::new(pl, tb, 60, logb); let mut aud = Auditor::new(pl, tb, logb); let mut done = 0;
      for ep in 0..12 { let items: Vec<(Vec<u8>, Vec<u8>)> = (0..25).map(|k| (format!("ubf-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect(); let msg = srv.append(&items);
        if let Some((t, nd)) = &msg.flush { if aud.index.is_some() && done == 0 { done = 1;
            let tags = ledger::ef_decode(&msg.tags, tb).unwrap(); let its: Vec<(u64, u64, u64)> = tags.iter().enumerate().map(|(k, x)| (*x, (aud.size + k) as u64, aud.epoch + 1)).collect(); let keep: HashSet<u64> = msg.kept.iter().cloned().collect();
            let ext: Vec<Entry> = aud.list.iter().chain(its.iter()).filter(|x| x.1 < msg.cut && !keep.contains(&x.1)).map(ledger::cell).collect(); let old = aud.index.clone().unwrap();
            show(&format!("flush (index digests with epochs {} -> {}), intact", old.epoch, nd.epoch), dict::verify_flush(&pl, Some(&old), nd, &ext, t));
            cases.push(jcase("flush", 1, pl.g, "intact", Some(&old), nd, t, Some(&ext), "true"));
            for (eo, en) in [(1000u64, 1001u64), (0, 1), (gf::P - 2, gf::P - 1), (old.epoch, nd.epoch + 1)] { let (mut o, mut n) = (old.clone(), nd.clone()); o.epoch = eo; n.epoch = en; let ok = dict::verify_flush(&pl, Some(&o), &n, &ext, t);
                show(&format!("flush: the same proof and entries with the epoch fields of the two index digests set to {} -> {}{}", eo, en, if en != eo + 1 { " (must be rejected)" } else { "" }), ok);
                cases.push(jcase("flush", 1, pl.g, &format!("flush with epoch fields {} -> {}", eo, en), Some(&o), &n, t, Some(&ext), &format!("{}", ok))); }
            let mut o = old.clone(); for c in o.fin.iter_mut() { *c = E([1, 2, 3]); } let ok = dict::verify_flush(&pl, Some(&o), nd, &ext, t); show(&format!("flush ({} audit): final polynomial of the old index digest replaced", if t.audit.full { "full" } else { "suffix" }), ok);
            cases.push(jcase("flush", 1, pl.g, "old digest: final polynomial replaced", Some(&o), nd, t, Some(&ext), &format!("{}", ok)));
        } }
        assert!(aud.step(&msg).is_some()); } }
    table::LIMBS.store(4, Relaxed);
    if let Some(f) = a.first() { crate::review_f::write_cases(f, &p, &cases); println!("unbound: wrote {} transitions and flushes with the Rust verdicts to {}", cases.len(), f); }
}

// ---------------------------------------------------------------------------------------------------------------- 9. where the honest dictionary prover stops
/// `Dict::append` with random labels until the prover's assert "dictionary full" fires: the number of entries then, against the
/// nominal capacity (a quarter of the cells of the top level).  usage: reviewi dictfull [RUNS]
static DICT_REFUSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// How far below its nominal capacity a dictionary stops taking updates: the slots of one address are full at every level.  The
/// reviewer found the honest prover panicking there; `Dict::try_append` now refuses the batch and leaves the dictionary unchanged.
pub fn dictfull(a: &[String]) {
    let runs: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(20); table::LIMBS.store(4, Relaxed); quiet_hook();
    for p in [Params { rho: 1, a: 1, j0: 8, g: 1, q: 1, b: 2 }, Params { rho: 1, a: 1, j0: 6, g: 1, q: 1, b: 4 }, Params { rho: 1, a: 2, j0: 2, g: 3, q: 1, b: 2 }, Params { rho: 1, a: 2, j0: 3, g: 4, q: 1, b: 4 }] {
        let cap = (p.b << p.j(p.g - 1)) / 4; let mut at: Vec<usize> = Vec::new(); let mut clean = 0usize;
        for r in 0..runs {
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut ep = 0usize;
                while d.count() + 4 <= cap { let items = crate::review_f::mk(&format!("df{}-{}-", r, p.j0), ep, 4); ep += 1; let n0 = d.count();
                    let before = prev.as_ref().map(crate::jdigest);
                    match d.try_append(&items, true) { Some(t) => { let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); prev = Some(dg); }
                                                       None => { assert!(before.is_none() || before == Some(crate::jdigest(&d.digest())), "a refused batch changed the dictionary"); assert_eq!(d.count(), n0); return Some(n0) } } }
                None }));
            match res { Ok(Some(n)) => at.push(n), Ok(None) => clean += 1, Err(_) => {} }
        }
        at.sort_unstable();
        println!("dictfull: {:?}: nominal capacity {} entries; {} of {} runs reached it; in the other {} the honest prover refused a batch that could not be placed (no panic, dictionary unchanged) when holding {:?} entries (sorted); runs that panicked={}", p, cap, clean, runs, at.len(), at, runs - clean - at.len());
    }
    // labels whose addresses agree in all bits the top level uses: b * g of them fill one address at every level, one more cannot be placed
    { let p = Params { rho: 3, a: 2, j0: 3, g: 5, q: 4, b: 4 }; let mask = (1u32 << p.j(p.g - 1)) - 1; let want = table::label_id(b"victim").1 & mask; let mut labels: Vec<Vec<u8>> = Vec::new(); let mut i = 0u64; let mut hashes = 0u64;
      while labels.len() < p.b * p.g + 1 { let l = format!("grind-{}", i).into_bytes(); i += 1; hashes += 1; if table::label_id(&l).1 & mask == want { labels.push(l); } }
      for n in [p.b * p.g, p.b * p.g + 1] {
          let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| { let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut ok = true;
              let mut refused = 0usize;
              for (ep, l) in labels[..n].iter().enumerate() { let before = prev.as_ref().map(crate::jdigest);
                  match d.try_append(&[(l.clone(), b"v".to_vec())], true) { Some(t) => { let dg = d.digest(); ok &= dict::verify_transition(&p, prev.as_ref(), &dg, &t); prev = Some(dg); }
                                                                            None => { refused += 1; ok &= before == Some(crate::jdigest(&d.digest())); } } let _ = ep; }
              (ok, d.count(), refused) }));
          match res { Ok((ok, c, refused)) => println!("dictfull: {:?}: {} labels with one address (found with {} hashes), one per epoch: all published transitions accepted and refused updates left the dictionary unchanged={} | updates refused={} (expected {}) | entries={} of a nominal capacity of {}", p, n, hashes, ok, refused, n - p.b * p.g, c, (p.b << p.j(p.g - 1)) / 4),
                      Err(e) => println!("dictfull: {:?}: {} labels with one address (found with {} hashes), one per epoch: the honest prover PANICKED: {} at {}", p, n, hashes, panic_msg(&e), last_at()) } } }
    let _ = std::panic::take_hook();
}

// ---------------------------------------------------------------------------------------------------------------- 10. block caps at the edges of the gate
/// Honest ledger runs with the block-cap exponent at 0, 1, 2 and 62, labels with many versions (several per epoch), every lag:
/// auditor accepts with the server's digest; newest value and full history right after every epoch; history as of earlier epochs.
/// usage: reviewi blockcap [EPOCHS]
pub fn blockcap(a: &[String]) {
    let epochs: u64 = a.first().and_then(|s| s.parse().ok()).unwrap_or(30); table::LIMBS.store(1, Relaxed); quiet_hook();
    let saved = ledger::MAX_BLOCKS_LOG.load(Relaxed);
    for cl in [0usize, 1, 2, 62, 63] { for (b, lag) in [(2usize, 0u64), (4, 1), (3, 3), (8, 2)] {
        ledger::MAX_BLOCKS_LOG.store(cl, Relaxed);
        let p = Params { rho: 2, a: 2, j0: 3, g: 5, q: 2, b }; let (tb, logb, m) = (40usize, 3usize, 30usize);
        if cl == 63 { println!("blockcap: exponent 63: params_ok = {} (must be false)", ledger::params_ok(&p, tb, logb)); break; }
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb); let mut rng = Rng(0x1234_5678_9ABC_DEF1 ^ (cl as u64 * 77 + b as u64));
            let mut truth: HashMap<Vec<u8>, Vec<(u64, [u8; 32])>> = HashMap::new(); let (mut lk, mut bad, mut rej) = (0usize, 0usize, 0usize); let mut first: Option<String> = None;
            for ep in 1..=epochs {
                let mut items: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
                for i in 0..rng.below(4) { items.push((b"heavy".to_vec(), format!("h{}-{}", ep, i).into_bytes())); }
                if ep % 2 == 0 { items.push((b"steady".to_vec(), format!("s{}", ep).into_bytes())); }
                for k in 0..3 { items.push((format!("pad{}-{}", ep, k).into_bytes(), b"v".to_vec())); }
                for (l, v) in &items { truth.entry(l.clone()).or_default().push((ep, ledger::value_hash(v))); }
                let msg = srv.append(&items);
                match aud.step(&msg).map(|d| d.same(&srv.digest())) { Some(true) => {}, x => { rej += 1; if first.is_none() { first = Some(format!("epoch {}: auditor answer {:?}", ep, x)); } break; } }
                let dg = srv.digest();
                for l in [&b"heavy"[..], &b"steady"[..], &b"nobody"[..]] {
                    let want: Vec<(u64, [u8; 32])> = truth.get(l).map(|v| v.iter().rev().cloned().collect()).unwrap_or_default();
                    let got = ledger::verify_lookup(&p, tb, logb, &dg, l, &srv.lookup(l, true), true).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>()); lk += 1;
                    if got.as_ref() != Some(&want) { bad += 1; if first.is_none() { first = Some(format!("epoch {}: full history of {:?} wrong or rejected ({} entries expected, got {:?})", ep, String::from_utf8_lossy(l), want.len(), got.map(|g| g.len()))); } }
                    let newest = ledger::verify_lookup(&p, tb, logb, &dg, l, &srv.lookup(l, false), false).map(|h| h.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>()); lk += 1;
                    if newest != Some(want.iter().take(1).cloned().collect::<Vec<_>>()) { bad += 1; if first.is_none() { first = Some(format!("epoch {}: newest value of {:?} wrong or rejected", ep, String::from_utf8_lossy(l))); } }
                    let t = 1 + rng.below(ep as usize) as u64; let want_t: Vec<(u64, [u8; 32])> = want.iter().filter(|x| x.0 <= t).cloned().collect();
                    let got_t = ledger::verify_lookup_at(&p, tb, logb, &dg, l, &srv.lookup_at(l, true, t), true, t).map(|h| h.0.iter().map(|x| (x.1, x.2)).collect::<Vec<_>>()); lk += 1;
                    if got_t != Some(want_t) { bad += 1; if first.is_none() { first = Some(format!("epoch {}: history of {:?} as of epoch {} wrong or rejected", ep, String::from_utf8_lossy(l), t)); } }
                }
            }
            (lk, bad, rej, first, truth.get(&b"heavy"[..]).map(|v| v.len()).unwrap_or(0))
        }));
        match res { Ok((lk, bad, rej, first, nh)) => println!("blockcap: exponent {:<2} b={} lag={}: label with {} versions | lookups={} wrong={} | honest messages rejected={}{}", cl, b, lag, nh, lk, bad, rej, first.map(|f| format!(" | FIRST PROBLEM: {}", f)).unwrap_or_default()),
                    Err(e) => println!("blockcap: exponent {} b={} lag={}: PANIC {} at {}", cl, b, lag, panic_msg(&e), last_at()) }
    } }
    ledger::MAX_BLOCKS_LOG.store(saved, Relaxed); let _ = std::panic::take_hook(); table::LIMBS.store(4, Relaxed);
}

// ---------------------------------------------------------------------------------------------------------------- 11. the reader and the shape of a ledger digest
/// Lookup proofs of an honest ledger against digests whose list of peaks, size, epoch, parameter hash or pending count were changed,
/// with the Rust reader's answers, in the layout of `ledgerexport` (for verify_ledger.py).   usage: reviewi peaks FILE
pub fn peaks(a: &[String]) {
    use crate::ledger::*;
    table::LIMBS.store(1, Relaxed);
    let p = Params { rho: 3, a: 2, j0: 3, g: 6, q: 4, b: 4 }; let (tb, m, logb) = (40usize, 40usize, 3usize);
    let hx = |h: &H| crate::hx(h);
    let jopen = |o: &Opening| format!("{{\"pos\":{},\"lh\":\"{}\",\"vh\":\"{}\",\"epoch\":{},\"lpos\":{},\"role\":{},\"path\":[{}]}}", o.pos, hx(&o.lh), hx(&o.vh), o.epoch, o.lpos, o.role, o.path.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","));
    let jproof = |pf: &LProof| format!("[{}]", pf.probes.iter().map(|pr| format!("{{\"index\":{},\"bucket\":[{}],\"bpath\":[{}],\"seals\":[{}],\"entries\":[{}]}}",
        pr.index.as_ref().map(|x| crate::jpath(x)).unwrap_or("null".into()), pr.bucket.iter().map(|t| format!("[{},{},{}]", t.0, t.1, t.2)).collect::<Vec<_>>().join(","),
        pr.bpath.iter().map(|h| format!("\"{}\"", hx(h))).collect::<Vec<_>>().join(","), pr.seals.iter().map(|o| jopen(o)).collect::<Vec<_>>().join(","), pr.entries.iter().map(|o| jopen(o)).collect::<Vec<_>>().join(","))).collect::<Vec<_>>().join(","));
    // the reader's digest has no pending count (see `ledgerexport`)
    let jdg = |d: &LDigest| format!("{{\"epoch\":{},\"size\":{},\"peaks\":[{}],\"pend_root\":\"{}\",\"ph\":\"{}\",\"index\":{}}}", d.epoch, d.size, d.peaks.iter().map(|(l, h)| format!("[{},\"{}\"]", l, hx(h))).collect::<Vec<_>>().join(","), hx(&d.pend_root), hx(&d.ph), d.index.as_ref().map(|x| crate::jdigest(x)).unwrap_or("null".into()));
    let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb); let mut cases: Vec<String> = Vec::new(); let (mut n, mut acc) = (0usize, 0usize); let mut by: BTreeMap<&'static str, (usize, usize)> = BTreeMap::new();
    for ep in 1..=23u64 {
        let k = [3usize, 5, 1, 8, 2, 7, 4][ep as usize % 7];
        let mut items: Vec<(Vec<u8>, Vec<u8>)> = (0..k).map(|i| (format!("pk-{}-{}", ep, i).into_bytes(), b"v".to_vec())).collect(); items.push((b"heavy".to_vec(), format!("h{}", ep).into_bytes()));
        let msg = srv.append(&items); assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
        let dg = srv.digest();
        for l in ["heavy", "pk-1-0", "absent"] {
            let lab = l.as_bytes(); let pf = srv.lookup(lab, true);
            for kind in 0..19usize {
                let mut d2 = dg.clone(); let np = d2.peaks.len();
                let what: &'static str = match kind {
                    0 => "intact",
                    1 => { if np < 2 { continue; } d2.peaks.swap(0, np - 1); "peaks: first and last exchanged" }
                    2 => { if np < 2 { continue; } d2.peaks.reverse(); "peaks: order reversed" }
                    3 => { d2.peaks.push((0, [5u8; 32])); "peaks: one more at level 0" }
                    4 => { let x = d2.peaks[np - 1]; d2.peaks.push(x); "peaks: last one twice" }
                    5 => { let l0 = d2.peaks[np - 1].0; d2.peaks[np - 1].0 = l0 + 1; "peaks: level of the last one raised" }
                    6 => { d2.peaks.insert(0, (40, [6u8; 32])); "peaks: a larger tree in front" }
                    7 => { d2.size += 1; "size raised by one" }
                    8 => { d2.size -= 1; "size lowered by one" }
                    9 => { d2.size += 1; d2.peaks.push((0, [5u8; 32])); "size raised by one with a peak at level 0 appended (shape may fit)" }
                    10 => { d2.peaks.pop(); "peaks: last one missing" }
                    11 => { d2.peaks[0].1[3] ^= 1; "peaks: hash of the first one changed" }
                    12 => { d2.ph[0] ^= 1; "parameter hash changed" }
                    13 => { d2.epoch += 1; "epoch raised by one" }
                    14 => continue,                                                                  // (was: pending count changed; the digest no longer has that field)
                    15 => { d2.size = 1u64 << 40; d2.peaks = vec![(40, d2.peaks[0].1)]; "size 2^40 with one peak" }
                    17 => { match d2.index.as_mut() { Some(ix) => { ix.epoch += 1000; } None => continue } "epoch field of the index digest raised by 1000" }
                    18 => { match d2.index.as_mut() { Some(ix) => { ix.epoch = gf::P; } None => continue } "epoch field of the index digest set to p (must be rejected)" }
                    _ => { d2.peaks.clear(); d2.size = 0; "empty log" }
                };
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify_lookup_range(&p, tb, logb, &d2, lab, &pf, true, 0, dg.epoch)));
                let r = match r { Ok(x) => x, Err(e) => { println!("peaks: PANIC {} ({})", panic_msg(&e), what); None } };
                n += 1; let ent = by.entry(what).or_insert((0, 0)); ent.0 += 1; if r.is_some() { acc += 1; ent.1 += 1; }
                let rj = r.map(|(h, beta)| format!("{{\"hits\":[{}],\"beta\":{}}}", h.iter().map(|y| format!("[{},{},\"{}\"]", y.0, y.1, hx(&y.2))).collect::<Vec<_>>().join(","), beta)).unwrap_or("null".into());
                cases.push(format!("{{\"digest\":{},\"label\":\"{}\",\"all\":true,\"since\":0,\"upto\":{},\"what\":\"{}\",\"proof\":{},\"rust\":{}}}", jdg(&d2), l, dg.epoch, what, jproof(&pf), rj));
            }
        }
    }
    let out = format!("{{\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"q\":{},\"deg\":{},\"tb\":{},\"logb\":{},\"max_blocks_log\":{},\"cases\":[\n{}\n]}}\n", p.rho, p.a, p.j0, p.g, p.b, p.q, gf::DEG, tb, logb, MAX_BLOCKS_LOG.load(Relaxed), cases.join(",\n"));
    std::fs::write(&a[0], out).expect("write"); table::LIMBS.store(4, Relaxed);
    println!("peaks: wrote {}: {} (digest, proof) pairs, {} accepted by the Rust reader", a[0], n, acc);
    for (k, (t, ok)) in &by { println!("peaks:   {:<70} tried={:<4} accepted={}", k, t, ok); }
}

// ---------------------------------------------------------------------------------------------------------------- 12. memory reserved by the tag decoder
/// A tag field of LEN bytes whose count field claims 8 * (LEN - 5) tags (the most `ef_decode` lets through) and whose data is zero.
/// The decoder reserves 8 bytes per claimed tag before it reads the data.   usage: reviewi efalloc LEN_MB   (run it under `ulimit -v`)
pub fn efalloc(a: &[String]) {
    let mb: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(16); let len = mb << 20; let tb = 40usize; let n = (len - 5) * 8;
    let mut b = vec![0u8; len]; b[..4].copy_from_slice(&(n as u32).to_le_bytes()); b[4] = split_of(n, tb) as u8;
    println!("efalloc: tag field of {} MB, count field {} (split {}); the decoder reserves {} MB for the low parts before reading them", mb, n, b[4], (n * 8) >> 20);
    let t0 = std::time::Instant::now(); let r = ledger::ef_decode(&b, tb);
    println!("efalloc: ef_decode returned {} after {:.2} s", if r.is_some() { "a list" } else { "None (reject)" }, t0.elapsed().as_secs_f64());
}

// ---------------------------------------------------------------------------------------------------------------- 13. lookups against digests with every top level
/// Lookups (present, absent, repeated labels) against the digest of every epoch of runs that start with quiet epochs, so that the top
/// level goes 0, 0, 1, 2, ...; with the Rust answers, in the layout of `export` (for verify_lookup.py).  usage: reviewi lookups FILE
pub fn lookups(a: &[String]) {
    table::LIMBS.store(4, Relaxed); let mut runs = Vec::new(); let (mut n, mut acc) = (0usize, 0usize); let mut tops: BTreeMap<usize, usize> = BTreeMap::new();
    let p = Params { rho: 2, a: 2, j0: 1, g: 5, q: 2, b: 4 };
    let sizes = [0usize, 0, 1, 1, 0, 3, 6, 0, 12, 20, 0, 40, 60, 1, 0, 90];
    let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let mut labels: Vec<String> = Vec::new();
    for (ep, sz) in sizes.iter().enumerate() {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..*sz).map(|k| { let l = if k % 5 == 4 && !labels.is_empty() { labels[(ep * 7 + k) % labels.len()].clone() } else { let l = format!("lk{}-{}", ep, k); labels.push(l.clone()); l }; (l.into_bytes(), format!("v{}-{}", ep, k).into_bytes()) }).collect();
        let t = d.append(&items, true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); *tops.entry(dg.top().unwrap()).or_insert(0) += 1;
        let mut cases = Vec::new(); let mut qs: Vec<String> = vec!["nobody".into(), format!("absent{}", ep)]; for k in 0..6 { if !labels.is_empty() { qs.push(labels[(ep * 13 + k * 5) % labels.len()].clone()); } }
        for l in &qs {
            let pf = d.lookup(l.as_bytes()); let r = dict::verify_lookup(&p, &dg, l.as_bytes(), &pf); n += 1; acc += r.is_some() as usize;
            let hits = r.as_ref().map(|h| format!("[{}]", h.iter().map(|x| format!("[{},{},{:?}]", x.epoch, x.level, x.vh)).collect::<Vec<_>>().join(","))).unwrap_or("null".into());
            cases.push(format!("{{\"label\":\"{}\",\"rust_hits\":{},\"proof\":{}}}", l, hits, crate::jpath(&pf)));
            // the same proof against the digest of the previous epoch (must be rejected unless nothing changed)
            if let Some(pd) = &prev { let r2 = dict::verify_lookup(&p, pd, l.as_bytes(), &pf); let hits2 = r2.as_ref().map(|h| format!("[{}]", h.iter().map(|x| format!("[{},{},{:?}]", x.epoch, x.level, x.vh)).collect::<Vec<_>>().join(","))).unwrap_or("null".into());
                runs.push(format!("{{\"mode\":0,\"attacked\":false,\"digest\":{},\"cases\":[{{\"label\":\"{}\",\"rust_hits\":{},\"proof\":{}}}]}}", crate::jdigest(pd), l, hits2, crate::jpath(&pf))); n += 1; acc += r2.is_some() as usize; }
        }
        runs.push(format!("{{\"mode\":0,\"attacked\":false,\"digest\":{},\"cases\":[{}]}}", crate::jdigest(&dg), cases.join(",")));
        prev = Some(dg);
    }
    let js = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"g\":{},\"b\":{},\"runs\":[{}]}}", gf::DEG, p.rho, p.a, p.j0, p.g, p.b, runs.join(","));
    std::fs::write(&a[0], js).unwrap(); println!("lookups: wrote {}: {} (digest, label, proof) triples, {} accepted by the Rust verifier; digests by top level: {:?}", a[0], n, acc, tops);
}

// ---------------------------------------------------------------------------------------------------------------- 14. the multiset verifier called directly
/// `merge::verify` is public; the entry points of `dict` only pass it tables of levels below g.  Called directly with a level index
/// at or above g it computes the cell width 1 + (g - 1 - i) + payload in unsigned arithmetic.
pub fn mergeapi() {
    let p = Params { rho: 2, a: 2, j0: 1, g: 3, q: 1, b: 2 };
    let pf = MergeProof { tabs: vec![merge::TabProof { ev_main: vec![], ev_w: vec![], ev_q: E::ZERO, w0: E::ZERO, mult_root: None, mult_pin: None, ev_m: vec![] }], aux_root: [0u8; 32], q_root: [0u8; 32], groots: vec![[0u8; 32]; 2], fin: vec![E::ZERO; 2], queries: vec![merge::Query { ops: vec![], rows: vec![], pa: vec![], pq: vec![] }], multi_bytes: 0, us: vec![] };
    for i in [2usize, 3, 7] {
        let pubs = vec![TabPub { kind: Kind::Level(i), logn: p.j(1), root: [1u8; 32], is_out: true, pin: Some(E::ONE) }];
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| merge::verify(&p, &pubs, 0, &pf, None, None)));
        println!("mergeapi: merge::verify with a table of level {} (g = {}): {}", i, p.g, match r { Ok(v) => format!("returned {}", v), Err(e) => format!("PANIC {}", panic_msg(&e)) });
    }
}
