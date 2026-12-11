//! Review I, second pass: experiments against the fixes for the first-pass findings F1-F7 (the statement of a proof, the refusal
//! path of the dictionary prover, the bound on the tag decoder, the legacy switches).
//! Every experiment is one command: `foldlog reviewj NAME [ARGS]` (the usage line is above each function).
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::dict::{self, Audit, Dict, Digest, Path, Span, Transition};
use crate::fri::{self, Params};
use crate::gf::{self, E};
use crate::ledger::{self, Auditor, EpochMsg, LDigest, Ledger};
use crate::merge::{self, MergeProof, TabPub};
use crate::merkle::{self, H};
use crate::review_f::{copy_t, jcase, jmerge, jtrans, mk, Rng};
use crate::table::{self, Entry, Kind, Table};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::Ordering::Relaxed;

pub fn run(a: &[String]) {
    let rest = if a.is_empty() { &a[..] } else { &a[1..] };
    match a.first().map(|s| s.as_str()).unwrap_or("") {
        "stmt" => stmt(rest),
        "matrix" => matrix(rest),
        "refuse" => refuse(rest),
        "bigbatch" => bigbatch(rest),
        "refusecost" => refusecost(rest),
        "ledgerfull" => ledgerfull(rest),
        "efx" => efx(rest),
        "modes" => modes(rest),
        "topaddr" => topaddr(rest),
        other => println!("unknown reviewj command {:?}", other),
    }
}

// ---------------------------------------------------------------------------------------------------------------- helpers
static LAST_PANIC_AT: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
fn quiet_hook() { if std::env::var("REVIEWJ_LOUD").is_ok() { return; } std::panic::set_hook(Box::new(|info| { let loc = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or("?".into()); if let Ok(mut g) = LAST_PANIC_AT.lock() { *g = loc; } })); }
fn last_at() -> String { LAST_PANIC_AT.lock().map(|g| g.clone()).unwrap_or_default() }
fn panic_msg(e: &Box<dyn std::any::Any + Send>) -> String { e.downcast_ref::<&str>().map(|s| s.to_string()).or(e.downcast_ref::<String>().cloned()).unwrap_or("?".into()) }
fn hx(h: &H) -> String { crate::hx(h) }
fn rand_h(rng: &mut Rng) -> H { let mut h = [0u8; 32]; for c in h.chunks_mut(8) { c.copy_from_slice(&rng.next().to_le_bytes()); } h }
fn rand_f(rng: &mut Rng) -> u64 { let x = rng.next() ^ (rng.next() << 20); if rng.below(8) == 0 { [0u64, 1, gf::P - 1, gf::P - 2][rng.below(4)] } else { x % gf::P } }
fn rand_e(rng: &mut Rng) -> E { E([rand_f(rng), rand_f(rng), rand_f(rng)]) }
/// a random digest that passes `dict::well_formed` (it need not be the digest of any dictionary)
fn rand_digest(rng: &mut Rng, p: &Params) -> Digest {
    let top = rng.below(p.g); let mut roots: Vec<Option<H>> = vec![None; p.g]; let mut pins: Vec<Option<E>> = vec![None; p.g];
    for i in 0..=top { if i == top || rng.below(3) != 0 { roots[i] = Some(rand_h(rng)); pins[i] = Some(rand_e(rng)); } }
    let mut groots: Vec<H> = (0..=top).map(|_| rand_h(rng)).collect(); groots[0] = [0u8; 32];
    let mut lpins: Vec<E> = (0..=top).map(|_| rand_e(rng)).collect(); lpins[0] = E::ZERO;
    let fin: Vec<E> = (0..1usize << p.j0).map(|_| rand_e(rng)).collect();
    let epoch = match rng.below(5) { 0 => 0, 1 => 1, 2 => gf::P - 1, 3 => rng.next() % 1000, _ => rng.next() % gf::P };
    Digest { epoch, roots, pins, groots, lpins, fin }
}

/// The k-th scalar of a structure is changed (a field element to its successor mod p, a hash in one bit, a plain integer by one).
struct Mut { k: usize, n: usize, hit: Option<String> }
impl Mut {
    fn new(k: usize) -> Mut { Mut { k, n: 0, hit: None } }
    fn f(&mut self, x: &mut u64, what: &str) { if self.n == self.k { *x = if *x >= gf::P - 1 { 0 } else { *x + 1 }; self.hit = Some(what.to_string()); } self.n += 1; }
    fn raw(&mut self, x: &mut u64, what: &str) { if self.n == self.k { *x = x.wrapping_add(1); self.hit = Some(what.to_string()); } self.n += 1; }
    fn h(&mut self, x: &mut H, what: &str) { if self.n == self.k { x[(self.k * 7) % 32] ^= 1 << (self.k % 8); self.hit = Some(what.to_string()); } self.n += 1; }
    fn e(&mut self, x: &mut E, what: &str) { for d in 0..gf::DEG { self.f(&mut x.0[d], what); } }
}
fn visit_digest(m: &mut Mut, d: &mut Digest, who: &str) {
    m.raw(&mut d.epoch, &format!("{}.epoch", who));
    for (i, r) in d.roots.iter_mut().enumerate() { if let Some(r) = r { m.h(r, &format!("{}.roots", who)); } }
    for v in d.pins.iter_mut().flatten() { m.e(v, &format!("{}.pins", who)); }
    for (i, g) in d.groots.iter_mut().enumerate() { m.h(g, &if i == 0 { format!("{}.groots[0] (unused, must be zero)", who) } else { format!("{}.groots", who) }); }
    for (i, v) in d.lpins.iter_mut().enumerate() { m.e(v, &if i == 0 { format!("{}.lpins[0] (unused, must be zero)", who) } else { format!("{}.lpins", who) }); }
    for v in d.fin.iter_mut() { m.e(v, &format!("{}.fin", who)); }
}
fn visit_merge(m: &mut Mut, pf: &mut MergeProof, who: &str) {
    for t in pf.tabs.iter_mut() {
        for v in t.ev_main.iter_mut() { m.e(v, &format!("{}.ev_main", who)); } for v in t.ev_w.iter_mut() { m.e(v, &format!("{}.ev_w", who)); }
        m.e(&mut t.ev_q, &format!("{}.ev_q", who)); m.e(&mut t.w0, &format!("{}.w0", who));
        if let Some(r) = t.mult_root.as_mut() { m.h(r, &format!("{}.mult_root", who)); } if let Some(v) = t.mult_pin.as_mut() { m.e(v, &format!("{}.mult_pin", who)); }
        for v in t.ev_m.iter_mut() { m.e(v, &format!("{}.ev_m", who)); }
    }
    m.h(&mut pf.aux_root, &format!("{}.aux_root", who)); m.h(&mut pf.q_root, &format!("{}.q_root", who));
    for (i, g) in pf.groots.iter_mut().enumerate() { m.h(g, &if i == 0 { format!("{}.groots[0] (unused, must be zero)", who) } else { format!("{}.groots", who) }); }
    for v in pf.fin.iter_mut() { m.e(v, &format!("{}.fin", who)); }
    for q in pf.queries.iter_mut() {
        for (c, pth) in q.ops.iter_mut() { for v in c.iter_mut() { m.e(v, &format!("{}.query coset", who)); } for h in pth.iter_mut() { m.h(h, &format!("{}.query coset path", who)); } }
        for rs in q.rows.iter_mut() { for r in rs.iter_mut() {
            for v in r.main.iter_mut() { m.f(v, &format!("{}.row main", who)); } for h in r.pm.iter_mut() { m.h(h, &format!("{}.row main path", who)); }
            for v in r.aux.iter_mut() { m.f(v, &format!("{}.row aux", who)); } for v in r.q.iter_mut() { m.f(v, &format!("{}.row q", who)); }
            for v in r.mult.iter_mut() { m.f(v, &format!("{}.row mult", who)); } for h in r.pmu.iter_mut() { m.h(h, &format!("{}.row mult path", who)); }
        } }
        for h in q.pa.iter_mut() { m.h(h, &format!("{}.path of the helper commitment", who)); } for h in q.pq.iter_mut() { m.h(h, &format!("{}.path of the quotient commitment", who)); }
    }
}
fn visit_audit(m: &mut Mut, a: &mut Audit, who: &str) {
    for p in a.paths.iter_mut() {
        for (c, pth) in p.ops.iter_mut() { for v in c.iter_mut() { m.e(v, &format!("{}.coset", who)); } for h in pth.iter_mut() { m.h(h, &format!("{}.coset path", who)); } }
        for r in p.rows.iter_mut().flatten() { for v in r.0.iter_mut() { m.f(v, &format!("{}.row", who)); } for h in r.1.iter_mut() { m.h(h, &format!("{}.row path", who)); } }
    }
}
fn visit_ext(m: &mut Mut, es: &mut Vec<Entry>, who: &str) {
    for e in es.iter_mut() { let mut a = e.addr as u64; m.raw(&mut a, &format!("{}.addr", who)); e.addr = a as u32; m.f(&mut e.lh[0], &format!("{}.tag", who)); m.f(&mut e.vh[0], &format!("{}.position", who)); m.f(&mut e.epoch, &format!("{}.epoch", who)); m.f(&mut e.seq, &format!("{}.seq", who)); }
}
fn jspan(sp: &Span) -> String { format!("{{\"t\":{},\"proof\":{}}}", sp.t, sp.proof.as_ref().map(|m| jmerge(m)).unwrap_or("null".into())) }
fn jaudit(a: &Audit) -> String { format!("{{\"start\":{},\"full\":{},\"paths\":[{}]}}", a.start, a.full, a.paths.iter().map(|x| crate::jpath(x)).collect::<Vec<_>>().join(",")) }
fn copy_audit(a: &Audit) -> Audit { Audit { start: a.start, full: a.full, paths: a.paths.clone(), multi_bytes: a.multi_bytes } }
fn copy_span(s: &Span) -> Span { Span { t: s.t, proof: s.proof.clone() } }
fn jdg(d: &Digest) -> String { crate::jdigest(d) }

// ---------------------------------------------------------------------------------------------------------------- 1. the statement
/// (a) Random well-formed digests: the statement of (kind, old, new, chain end) with the Rust function, written for the Python one.
/// (b) Injectivity on well-formed digests: every single-scalar change of either digest, every other kind, the presence of the old
///     digest and of the chain end must change the statement; all values seen must be pairwise different.
/// (c) Outside well-formed digests the function is not injective (a level without a pin is absorbed as its bare root): the example
///     is printed together with what `well_formed` says about it.
/// usage: reviewj stmt FILE [N] [SEED]
pub fn stmt(a: &[String]) {
    let file = a[0].clone(); let n: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(400); let seed: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(1);
    let mut rng = Rng(seed.wrapping_mul(0x9E3779B97F4A7C15) | 1); let mut lines: Vec<String> = Vec::new();
    let (mut bases, mut changes, mut same_as_base, mut dup) = (0usize, 0usize, 0usize, 0usize); let mut first: Option<String> = None;
    for it in 0..n {
        let p = Params { rho: 1 + rng.below(3), a: 1 + rng.below(3), j0: rng.below(3), g: 1 + rng.below(6), q: 1, b: 1 + rng.below(4) };
        let kind = [dict::ST_TRANSITION, dict::ST_FLUSH, dict::ST_SPAN, dict::ST_FULL][rng.below(4)];
        let old = if rng.below(4) != 0 { Some(rand_digest(&mut rng, &p)) } else { None }; let new = rand_digest(&mut rng, &p); let end = if rng.below(3) != 0 { Some(rand_h(&mut rng)) } else { None };
        assert!(dict::well_formed(&p, &new).is_some() && old.as_ref().map(|d| dict::well_formed(&p, d).is_some()).unwrap_or(true), "the generator makes well-formed digests");
        let st = dict::statement(kind, old.as_ref(), &new, end.as_ref()); bases += 1;
        lines.push(format!("{{\"deg\":{},\"g\":{},\"j0\":{},\"kind\":{},\"old\":{},\"new\":{},\"end\":{},\"rust\":\"{}\"}}", gf::DEG, p.g, p.j0, kind, old.as_ref().map(jdg).unwrap_or("null".into()), jdg(&new), end.map(|h| format!("\"{}\"", hx(&h))).unwrap_or("null".into()), hx(&st)));
        if it >= 60 { continue; }
        // (b) every single change
        let mut seen: HashMap<H, String> = HashMap::new(); seen.insert(st, "base".into());
        let mut note = |seen: &mut HashMap<H, String>, s: H, what: String, changes: &mut usize, same_as_base: &mut usize, dup: &mut usize, first: &mut Option<String>| {
            *changes += 1; if s == st { *same_as_base += 1; if first.is_none() { *first = Some(format!("statement unchanged by: {}", what)); } }
            else if let Some(prev) = seen.insert(s, what.clone()) { *dup += 1; if first.is_none() { *first = Some(format!("two different changes give one statement: {} / {}", prev, what)); } } };
        for which in 0..2 {
            let base_d = if which == 0 { match &old { Some(d) => d.clone(), None => continue } } else { new.clone() };
            let mut cnt = Mut::new(usize::MAX); let mut tmp = base_d.clone(); visit_digest(&mut cnt, &mut tmp, ""); let total = cnt.n;
            for k in 0..total { let mut d2 = base_d.clone(); let mut m = Mut::new(k); visit_digest(&mut m, &mut d2, if which == 0 { "old" } else { "new" });
                let s = if which == 0 { dict::statement(kind, Some(&d2), &new, end.as_ref()) } else { dict::statement(kind, old.as_ref(), &d2, end.as_ref()) };
                note(&mut seen, s, format!("scalar {} ({})", k, m.hit.unwrap_or_default()), &mut changes, &mut same_as_base, &mut dup, &mut first); }
            // a level below the top switched between present and absent; the top level raised by one (with its chain layer)
            let top = base_d.top().unwrap();
            for i in 0..top { let mut d2 = base_d.clone(); if d2.roots[i].is_some() { d2.roots[i] = None; d2.pins[i] = None; } else { d2.roots[i] = Some([0xEEu8; 32]); d2.pins[i] = Some(E::ZERO); }
                assert!(dict::well_formed(&p, &d2).is_some());
                let s = if which == 0 { dict::statement(kind, Some(&d2), &new, end.as_ref()) } else { dict::statement(kind, old.as_ref(), &d2, end.as_ref()) };
                note(&mut seen, s, format!("level {} switched between present and absent (a new table gets the root 0xEE..EE and the pin 0)", i), &mut changes, &mut same_as_base, &mut dup, &mut first); }
            if top + 1 < p.g { let mut d2 = base_d.clone(); d2.roots[top + 1] = Some([0u8; 32]); d2.pins[top + 1] = Some(E::ZERO); d2.groots.push([0u8; 32]); d2.lpins.push(E::ZERO); assert!(dict::well_formed(&p, &d2).is_some());
                let s = if which == 0 { dict::statement(kind, Some(&d2), &new, end.as_ref()) } else { dict::statement(kind, old.as_ref(), &d2, end.as_ref()) };
                note(&mut seen, s, "one more level above the top (all-zero root, pin, chain root and layer pin)".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); }
        }
        for k2 in [dict::ST_TRANSITION, dict::ST_FLUSH, dict::ST_SPAN, dict::ST_FULL, 0u8, 5] { if k2 != kind { note(&mut seen, dict::statement(k2, old.as_ref(), &new, end.as_ref()), format!("kind {}", k2), &mut changes, &mut same_as_base, &mut dup, &mut first); } }
        if let Some(o) = &old { note(&mut seen, dict::statement(kind, None, &new, end.as_ref()), "old digest removed".into(), &mut changes, &mut same_as_base, &mut dup, &mut first);
            note(&mut seen, dict::statement(kind, Some(&new), o, end.as_ref()), "old and new exchanged".into(), &mut changes, &mut same_as_base, &mut dup, &mut first);
            note(&mut seen, dict::statement(kind, None, o, end.as_ref()), "the old digest alone, as the new one".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); }
        else { note(&mut seen, dict::statement(kind, Some(&new), &new, end.as_ref()), "the new digest also given as the old one".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); }
        match end { Some(e) => { note(&mut seen, dict::statement(kind, old.as_ref(), &new, None), "chain end removed".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); let mut e2 = e; e2[0] ^= 1; note(&mut seen, dict::statement(kind, old.as_ref(), &new, Some(&e2)), "chain end changed".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); }
                    None => { note(&mut seen, dict::statement(kind, old.as_ref(), &new, Some(&[0u8; 32])), "all-zero chain end added".into(), &mut changes, &mut same_as_base, &mut dup, &mut first); } }
    }
    println!("stmt: {} random (kind, old, new, chain end) with well-formed digests written with the Rust statement | injectivity on 60 of them: single changes tried={} statement unchanged={} two changes with one statement={}", bases, changes, same_as_base, dup);
    if let Some(f) = first { println!("stmt: FIRST PROBLEM: {}", f); }
    // (c) outside well-formed digests
    { let p = Params { rho: 2, a: 2, j0: 1, g: 4, q: 1, b: 2 }; let d1 = loop { let d = rand_digest(&mut rng, &p); if d.top().unwrap() >= 1 { break d; } };
      let i = d1.top().unwrap(); let (r, v) = (d1.roots[i].unwrap(), d1.pins[i].unwrap());
      // the level without its pin, its root replaced by the hash that a level with a pin is absorbed as
      let mut row: Vec<u64> = (0..4).map(|k| { let mut b = [0u8; 8]; b.copy_from_slice(&r[8 * k..8 * k + 8]); u64::from_le_bytes(b) }).collect(); row.extend(v.0);
      let mut d2 = d1.clone(); d2.roots[i] = Some(merkle::hash_row(&row)); d2.pins[i] = None;
      let mut d3 = d2.clone(); d3.pins.truncate(i);                                          // the same with the pin list cut short
      let e = [7u8; 32];
      println!("stmt: outside well-formed digests: D1 (level {} with root R and pin v), D2 (level {} with root H(0, R, v) and no pin), D3 (D2 with the pin list cut short): statement(D1) == statement(D2): {} == statement(D3): {} | well_formed(D1)={} well_formed(D2)={} well_formed(D3)={} (the verifiers check well_formed before they compute a statement)",
          i, i, dict::statement(dict::ST_FULL, None, &d1, Some(&e)) == dict::statement(dict::ST_FULL, None, &d2, Some(&e)), dict::statement(dict::ST_FULL, None, &d1, Some(&e)) == dict::statement(dict::ST_FULL, None, &d3, Some(&e)),
          dict::well_formed(&p, &d1).is_some(), dict::well_formed(&p, &d2).is_some(), dict::well_formed(&p, &d3).is_some());
      lines.push(format!("{{\"deg\":{},\"g\":{},\"j0\":{},\"kind\":{},\"old\":null,\"new\":{},\"end\":\"{}\",\"rust\":\"{}\",\"odd\":\"D2: a level without a pin\"}}", gf::DEG, p.g, p.j0, dict::ST_FULL, jdg(&d2), hx(&e), hx(&dict::statement(dict::ST_FULL, None, &d2, Some(&e)))));
      lines.push(format!("{{\"deg\":{},\"g\":{},\"j0\":{},\"kind\":{},\"old\":null,\"new\":{},\"end\":\"{}\",\"rust\":\"{}\",\"odd\":\"D3: the pin list shorter than the root list\"}}", gf::DEG, p.g, p.j0, dict::ST_FULL, jdg(&d3), hx(&e), hx(&dict::statement(dict::ST_FULL, None, &d3, Some(&e))))); }
    std::fs::write(&file, format!("[\n{}\n]\n", lines.join(",\n"))).unwrap(); println!("stmt: wrote {} statements to {}", lines.len(), file);
}

// ---------------------------------------------------------------------------------------------------------------- 2. every scalar of every verifier input
enum Obj { T { old: Option<Digest>, new: Digest, t: Transition, ext: Option<Vec<Entry>> }, S { old: Digest, new: Digest, sp: Span }, A { dg: Digest, au: Audit } }
struct MBase { p: Params, limbs: usize, name: String, obj: Obj }
fn clone_obj(o: &Obj) -> Obj { match o { Obj::T { old, new, t, ext } => Obj::T { old: old.clone(), new: new.clone(), t: copy_t(t), ext: ext.clone() }, Obj::S { old, new, sp } => Obj::S { old: old.clone(), new: new.clone(), sp: copy_span(sp) }, Obj::A { dg, au } => Obj::A { dg: dg.clone(), au: copy_audit(au) } } }
fn verdict(b: &MBase, o: &Obj) -> (bool, bool) {
    table::LIMBS.store(b.limbs, Relaxed);
    match o { Obj::T { old, new, t, ext: Some(es) } => { let ok = dict::verify_flush(&b.p, old.as_ref(), new, es, t); (ok, ok) }
              Obj::T { old, new, t, ext: None } => dict::verify_parts(&b.p, old.as_ref(), new, t),
              Obj::S { old, new, sp } => { let ok = dict::verify_span(&b.p, old, new, sp); (ok, ok) }
              Obj::A { dg, au } => { let ok = dict::verify_full_audit(&b.p, dg, au); (ok, ok) } }
}
/// every scalar of the object; `part` selects one component so that the report can name it
fn visit_obj(m: &mut Mut, o: &mut Obj) {
    match o {
        Obj::T { old, new, t, ext } => {
            if let Some(d) = old.as_mut() { visit_digest(m, d, "old digest"); } visit_digest(m, new, "new digest");
            let mut x = t.target as u64; m.raw(&mut x, "transition.target"); t.target = x as usize; let mut x = t.batch_logn as u64; m.raw(&mut x, "transition.batch size"); t.batch_logn = x as usize;
            m.h(&mut t.batch_root, "transition.batch root"); m.e(&mut t.batch_pin, "transition.batch pin");
            visit_merge(m, &mut t.merge, "merge proof");
            let mut x = t.audit.start as u64; m.raw(&mut x, "audit.start"); t.audit.start = x as usize; let mut x = t.audit.full as u64; m.raw(&mut x, "audit.kind"); t.audit.full = x & 1 == 1;
            visit_audit(m, &mut t.audit, "audit");
            if let Some(es) = ext.as_mut() { visit_ext(m, es, "verifier's entries"); }
        }
        Obj::S { old, new, sp } => {
            visit_digest(m, old, "earlier digest"); visit_digest(m, new, "later digest"); let mut x = sp.t as u64; m.raw(&mut x, "span.level field"); sp.t = x as usize;
            if let Some(pf) = sp.proof.as_mut() { visit_merge(m, pf, "skip proof"); }
        }
        Obj::A { dg, au } => { visit_digest(m, dg, "digest"); let mut x = au.start as u64; m.raw(&mut x, "audit.start"); au.start = x as usize; let mut x = au.full as u64; m.raw(&mut x, "audit.kind"); au.full = x & 1 == 1; visit_audit(m, au, "audit"); }
    }
}
fn jobj(b: &MBase, o: &Obj, what: &str, v: (bool, bool)) -> String {
    let g = b.p.g; let what = what.replace('"', "'");
    match o { Obj::T { old, new, t, ext } => format!("{{\"type\":\"case\",\"limbs\":{},\"g\":{},\"case\":{}}}", b.limbs, g, jcase(if ext.is_some() { "flush" } else { "transition" }, b.limbs, g, &what, old.as_ref(), new, t, ext.as_deref(), &if ext.is_some() { format!("{}", v.0 && v.1) } else { format!("[{},{}]", v.0, v.1) })),
              Obj::S { old, new, sp } => format!("{{\"type\":\"span\",\"limbs\":{},\"g\":{},\"what\":\"{}\",\"old\":{},\"new\":{},\"span\":{},\"rust\":{}}}", b.limbs, g, what, jdg(old), jdg(new), jspan(sp), v.0),
              Obj::A { dg, au } => format!("{{\"type\":\"audit\",\"limbs\":{},\"g\":{},\"what\":\"{}\",\"digest\":{},\"audit\":{},\"rust\":{}}}", b.limbs, g, what, jdg(dg), jaudit(au), v.0) }
}
/// Accepted transitions (first, quiet, suffix audit, full audit), flushes of the ledger (first, suffix, full), skip proofs (with a
/// proof; nothing at or below the level field, no proof) and full audits: every scalar of every input (both digests, the proof, the
/// structural fields, the verifier's own entries) is changed, one at a time.  Listed: what is still accepted.  A sample and every
/// accepted case are written, with the Rust verdicts, for `review_scripts/i/ddiff.py`.
/// usage: reviewj matrix FILE [EXPORT_EVERY] [Q]
pub fn matrix(a: &[String]) {
    let file = a[0].clone(); let every: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(40); let q: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(2);
    let p = Params { rho: 2, a: 2, j0: 2, g: 4, q, b: 3 }; quiet_hook(); let mut bases: Vec<MBase> = Vec::new();
    // ---- dictionary
    table::LIMBS.store(4, Relaxed);
    for suffix in [true, false] {
        let sizes = [12usize, 0, 2, 0, 30, 3, 0, 9]; let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut snaps, mut digs): (Vec<Dict>, Vec<Digest>) = (Vec::new(), Vec::new());
        for (ep, n) in sizes.iter().enumerate() {
            let t = d.append(&mk("mx", ep, *n), suffix); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t));
            let want = if suffix { [0usize, 1, 2, 5, 7].contains(&ep) } else { [2usize, 3].contains(&ep) };
            if want { bases.push(MBase { p, limbs: 4, name: format!("transition, epoch {} ({} updates, {} audit, target {}, old digest {})", ep + 1, n, if t.audit.full { "full" } else { "suffix" }, t.target, if prev.is_some() { "given" } else { "absent" }), obj: Obj::T { old: prev.clone(), new: dg.clone(), t: copy_t(&t), ext: None } }); }
            snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg);
        }
        if suffix {
            for (s, e) in [(4usize, 8usize), (2, 4), (3, 4), (6, 7), (1, 2)] {
                let mut later = snaps[e - 1].clone(); later.strict = true; let sp = later.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[e - 1]), false); assert!(dict::verify_span(&p, &digs[s - 1], &digs[e - 1], &sp), "honest span");
                bases.push(MBase { p, limbs: 4, name: format!("skip proof over ({}, {}], level field {}, {}", s, e, sp.t, if sp.proof.is_some() { "with a proof" } else { "NO PROOF (nothing at or below the level field)" }), obj: Obj::S { old: digs[s - 1].clone(), new: digs[e - 1].clone(), sp } });
            }
            for e in [1usize, 5, 8] { let mut x = snaps[e - 1].clone(); x.strict = true; x.rebuild_chain(None); x.epoch = digs[e - 1].epoch; let top = digs[e - 1].top().unwrap(); let au = x.audit(top, true); assert!(dict::verify_full_audit(&p, &digs[e - 1], &au), "honest full audit");
                bases.push(MBase { p, limbs: 4, name: format!("full audit at epoch {} (top level {})", e, top), obj: Obj::A { dg: digs[e - 1].clone(), au } }); }
        }
    }
    // a run whose first tables sit above level 0, followed by quiet epochs: a skip over the quiet epochs has nothing at or below its level field
    { let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut snaps, mut digs): (Vec<Dict>, Vec<Digest>) = (Vec::new(), Vec::new());
      for (ep, n) in [30usize, 0, 0, 0].iter().enumerate() { let t = d.append(&mk("my", ep, *n), true); let dg = d.digest(); assert!(dict::verify_transition(&p, prev.as_ref(), &dg, &t)); snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg); }
      for (s, e) in [(2usize, 4usize), (3, 4)] { let mut later = snaps[e - 1].clone(); later.strict = true; let sp = later.span_prove(&snaps[s - 1], (&digs[s - 1], &digs[e - 1]), false); assert!(dict::verify_span(&p, &digs[s - 1], &digs[e - 1], &sp), "honest span");
          bases.push(MBase { p, limbs: 4, name: format!("skip proof over quiet epochs ({}, {}], level field {}, {}", s, e, sp.t, if sp.proof.is_some() { "with a proof" } else { "NO PROOF (nothing at or below the level field)" }), obj: Obj::S { old: digs[s - 1].clone(), new: digs[e - 1].clone(), sp } }); } }
    // ---- flushes of the ledger
    table::LIMBS.store(1, Relaxed);
    for lag in [0u64, 2] {
        let (tb, m, logb) = (40usize, 9usize, 2usize); let mut srv = Ledger::new(p, tb, m, logb); srv.lag = lag; let mut aud = Auditor::new(p, tb, logb); let mut nf = 0;
        for ep in 0..14 {
            let items: Vec<(Vec<u8>, Vec<u8>)> = (0..5).map(|k| (format!("mxl-{}-{}-{}", lag, ep, k).into_bytes(), b"v".to_vec())).collect(); let msg = srv.append(&items);
            if let Some((t, nd)) = &msg.flush { nf += 1; if nf <= 3 {
                let tags = ledger::ef_decode(&msg.tags, tb).unwrap(); let keep: HashSet<u64> = msg.kept.iter().cloned().collect();
                let its: Vec<(u64, u64, u64)> = tags.iter().enumerate().map(|(k, tg)| (*tg, (aud.size + k) as u64, aud.epoch + 1)).collect();
                let ext: Vec<Entry> = aud.list.iter().chain(its.iter()).filter(|x| x.1 < msg.cut && !keep.contains(&x.1)).map(ledger::cell).collect(); assert!(dict::verify_flush(&p, aud.index.as_ref(), nd, &ext, t));
                bases.push(MBase { p, limbs: 1, name: format!("flush number {} (lag {}, {} entries, {} audit, target {}, old index digest {})", nf, lag, ext.len(), if t.audit.full { "full" } else { "suffix" }, t.target, if aud.index.is_some() { "given" } else { "absent" }), obj: Obj::T { old: aud.index.clone(), new: nd.clone(), t: copy_t(t), ext: Some(ext) } });
            } }
            assert!(aud.step(&msg).map(|d| d.same(&srv.digest())).unwrap_or(false));
        }
    }
    // ---- every scalar
    let mut lines: Vec<String> = Vec::new(); let (mut tried, mut accepted, mut panics) = (0usize, 0usize, 0usize); let mut acc: BTreeMap<String, usize> = BTreeMap::new(); let mut per: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for b in &bases {
        assert!({ let v = verdict(b, &b.obj); v.0 && v.1 }, "base accepted");
        lines.push(format!("{}", jobj(b, &b.obj, &format!("{}: intact", b.name), (true, true))));
        let mut cnt = Mut::new(usize::MAX); let mut tmp = clone_obj(&b.obj); visit_obj(&mut cnt, &mut tmp); let total = cnt.n; let (mut bt, mut ba) = (0usize, 0usize);
        for k in 0..total {
            let mut o = clone_obj(&b.obj); let mut m = Mut::new(k); visit_obj(&mut m, &mut o); let what = m.hit.unwrap_or_default();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verdict(b, &o))); tried += 1; bt += 1;
            let v = match r { Ok(v) => v, Err(e) => { panics += 1; println!("matrix: PANIC {} at {} ({}: {})", panic_msg(&e), last_at(), b.name, what); (false, false) } };
            let ent = per.entry(what.clone()).or_insert((0, 0)); ent.0 += 1;
            if v.0 && v.1 { accepted += 1; ba += 1; ent.1 += 1; *acc.entry(format!("{} | changed: {}", b.name, what)).or_insert(0) += 1; }
            if (v.0 && v.1) || k % every == 0 { lines.push(jobj(b, &o, &format!("{}: scalar {} ({})", b.name, k, what), v)); }
        }
        println!("matrix: {:<110} scalars changed one at a time: {:<6} still accepted: {}", b.name, bt, ba);
    }
    let _ = std::panic::take_hook(); table::LIMBS.store(4, Relaxed);
    println!("matrix: {} bases, {} single-scalar changes, panics={}, still accepted={}", bases.len(), tried, panics, accepted);
    for (w, n) in &acc { println!("matrix: ACCEPTED x{}: {}", n, w); }
    if std::env::var("REVIEWJ_FIELDS").is_ok() { for (w, (t, ok)) in &per { println!("matrix:   field {:<60} tried={:<7} accepted={}", w, t, ok); } }
    let out = format!("{{\"deg\":{},\"rho\":{},\"a\":{},\"j0\":{},\"q\":{},\"b\":{},\"b1\":{},\"items\":[\n{}\n]}}\n", gf::DEG, p.rho, p.a, p.j0, p.q, p.b, p.b, lines.join(",\n"));
    std::fs::write(&file, out).expect("write"); println!("matrix: wrote {} cases with the Rust verdicts to {}", lines.len(), file);
}

// ---------------------------------------------------------------------------------------------------------------- 3. refusal paths of try_append
fn top_cap(p: &Params) -> usize { (p.b << p.j(p.g - 1)) / 4 }
/// `try_append` must leave the dictionary (epoch, seq, tables, digest) exactly as it was on every refusal path, and a later honest
/// append must be accepted and verify against the digest from before the refusal.  The dictionary is compared with a twin that only
/// ever receives the accepted batches; refused batches are: more entries than the levels hold, one address full at every level (many
/// versions of one label), and the same with flat / keep_empty / reversed placement / non-incremental chains.
/// usage: reviewj refuse [TRIALS] [SEED]
pub fn refuse(a: &[String]) {
    let trials: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(120);
    let seed: u64 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(424242);
    table::LIMBS.store(1, Relaxed); quiet_hook(); let mut rng = Rng(seed | 1);
    let (mut ref_cap, mut ref_addr, mut ref_other, mut late_ok, mut late_bad, mut panics, mut mism) = (0usize, 0usize, 0usize, 0usize, 0usize, 0usize, 0usize);
    let mut notes: Vec<String> = Vec::new();
    for t in 0..trials {
        let p = Params { rho: 1 + rng.below(3), a: 1 + rng.below(3), j0: 1 + rng.below(3), g: 1 + rng.below(4), q: 1 + rng.below(3), b: 2 + rng.below(5) };
        let cap_top = top_cap(&p);
        let (flat, keep_empty, rev, inc) = (rng.below(5) == 0, rng.below(5) == 0, rng.below(5) == 0, rng.below(5) != 0);
        let mut d = Dict::new(p); d.flat = flat; d.keep_empty = keep_empty; d.rev_place = rev; d.incremental = inc;
        let mut twin = Dict::new(p); twin.flat = flat; twin.keep_empty = keep_empty; twin.rev_place = rev; twin.incremental = inc;
        let mut prev: Option<Digest> = None; let mut dead = false;
        for round in 0..8 {
            let mut items: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
            match rng.below(6) {
                0 => {}
                1 => { let n = 1 + rng.below(cap_top.min(40) + 1); for j in 0..n { items.push((format!("rf{}-{}-{}", t, round, j).into_bytes(), b"v".to_vec())); } }
                2 => { let mut n = 2 + rng.below(p.b * p.g + 6); for j in 0..n { items.push((format!("hot{}-{}-{}", t, round, j).into_bytes(), format!("v{}", j).into_bytes())); } n = 1 + rng.below(4); for j in 0..n { items.push((format!("hot{}-{}-0", t, round).into_bytes(), format!("w{}", j).into_bytes())); } }
                3 => { let n = cap_top + 1 + rng.below(3); for j in 0..n { items.push((format!("big{}-{}-{}", t, round, j).into_bytes(), b"b".to_vec())); } }
                4 => { let n = p.b * p.g + 1; for j in 0..n { items.push((format!("col{}-{}-0", t, round).into_bytes(), format!("c{}", j).into_bytes())); } }
                _ => { let n = rng.below(3); for j in 0..n { items.push((format!("rf{}-{}-{}", t, round, j).into_bytes(), b"v".to_vec())); } }
            }
            let suffix = rng.below(2) == 0;
            let pre = if d.top().is_some() { Some(d.digest()) } else { None };
            if twin.top().is_some() { let td = crate::jdigest(&twin.digest()); let pd = pre.as_ref().map(crate::jdigest); if Some(td) != pd { mism += 1; notes.push(format!("twin diverged before round {} of trial {}", round, t)); dead = true; break; } }
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.try_append(&items, suffix)));
            let got = match r { Ok(x) => x, Err(e) => { panics += 1; notes.push(format!("try_append panicked trial {} round {}: {} at {}", t, round, panic_msg(&e), last_at())); dead = true; break; } };
            match got {
                Some(tr) => {
                    let dg = d.digest(); if !dict::verify_transition(&p, prev.as_ref(), &dg, &tr) { mism += 1; notes.push(format!("an honest transition was rejected trial {} round {}", t, round)); }
                    let tw = twin.try_append(&items, suffix); if tw.is_none() { mism += 1; notes.push(format!("the twin refused what the first accepted trial {} round {}", t, round)); }
                    if twin.top().is_none() || crate::jdigest(&twin.digest()) != crate::jdigest(&dg) { mism += 1; }
                    prev = Some(dg);
                }
                None => {
                    let after = if d.top().is_some() { Some(d.digest()) } else { None };
                    let same = match (&pre, &after) { (None, None) => true, (Some(x), Some(y)) => crate::jdigest(x) == crate::jdigest(y), _ => false };
                    let epok = d.epoch == prev.as_ref().map(|x| x.epoch).unwrap_or(0); let cntok = d.count() == twin.count();
                    if !same || !epok || !cntok { mism += 1; notes.push(format!("a refusal changed the dictionary trial {} round {} (state same {} epoch ok {} count ok {})", t, round, same, epok, cntok)); }
                    if items.len() > cap_top { ref_cap += 1; } else if items.len() > p.b * p.g { ref_addr += 1; } else { ref_other += 1; }
                    if d.count() + 1 <= cap_top && d.top().is_some() || d.top().is_none() {
                        let its: Vec<(Vec<u8>, Vec<u8>)> = vec![(format!("later{}-{}-{}", t, round, rng.next()).into_bytes(), b"l".to_vec())];
                        match d.try_append(&its, true) {
                            Some(tr) => { let dg = d.digest(); if dict::verify_transition(&p, prev.as_ref(), &dg, &tr) { late_ok += 1; let _ = twin.try_append(&its, true); if twin.top().is_none() || crate::jdigest(&twin.digest()) != crate::jdigest(&dg) { mism += 1; } prev = Some(dg); } else { late_bad += 1; notes.push(format!("a later append after a refusal did not verify trial {} round {}", t, round)); } }
                            None => { late_bad += 1; notes.push(format!("a later append after a refusal was refused again trial {} round {} (count {} of top-level capacity {})", t, round, d.count(), cap_top)); }
                        }
                    }
                }
            }
        }
        if dead { continue }
    }
    let _ = std::panic::take_hook();
    println!("refuse: {} trials, flat/keep_empty/rev/inc variants and empty (quiet) epochs; refusals: oversized batch {} / one address full {} / other {}; a later honest append was accepted and verified {} times, refused or failed {} times; state mismatches {}; panics {}", trials, ref_cap, ref_addr, ref_other, late_ok, late_bad, mism, panics);
    for n in notes.iter().take(12) { println!("refuse: {}", n); }
}

// ---------------------------------------------------------------------------------------------------------------- 4. the batch table is built before the capacity check
/// `try_append_core` builds the committed batch table before the capacity check, and `batch_table` chooses its logn from the batch
/// size alone (it may lie above the last level).  A batch that cannot be placed therefore costs a table of its own size, and one
/// that pushes the class past j0 + a*(g-1) may leave the parameter domain.  Cases:
///   small  - a batch one entry over the top-level capacity of usual parameters (refused after a small table)
///   over   - a batch of 257 entries on a dictionary whose capacity is 64: the class of the batch is above the last level
///   mid    - 32769 entries on the same dictionary: the batch table has 2^22 slots and 6 columns of 2^24 points (12.5 s, not run under 2 GB)
///   abort  - 4194305 entries: 2^29 slots (12.9 GiB) are reserved before the capacity check (not run under 2 GB)
/// usage: reviewj bigbatch small|over|mid|abort
pub fn bigbatch(a: &[String]) {
    let case = a.first().map(|s| s.as_str()).unwrap_or("small"); table::LIMBS.store(1, Relaxed); quiet_hook();
    let p = Params { rho: 2, a: 7, j0: 1, g: 2, q: 1, b: 1 };
    match case {
        "small" => { let q = Params { rho: 2, a: 2, j0: 3, g: 5, q: 2, b: 4 }; let cap = top_cap(&q); let n = cap + 1;
            let mut d = Dict::new(q); let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("s{}", k).into_bytes(), b"v".to_vec())).collect();
            println!("bigbatch: small: rho=2 a=2 j0=3 g=5 b=4, top-level capacity {}; {} entries (one over capacity), which must be refused", cap, n);
            let t0 = std::time::Instant::now(); let r = d.try_append(&items, true); let el = t0.elapsed();
            println!("bigbatch: small: try_append returned None={} after {:?}; epoch {} seq {} count {} (must be 0) -> dictionary unchanged={}", r.is_none(), el, d.epoch, d.seq, d.count(), d.epoch == 0 && d.seq == 0 && d.count() == 0); }
        "over" => { assert!(p.ok()); let cap = top_cap(&p); let n = 257usize;
            let mut d = Dict::new(p); let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("o{}", k).into_bytes(), b"v".to_vec())).collect();
            println!("bigbatch: over: rho=2 a=7 j0=1 g=2 b=1 (legal; the top level has 2^{} = {} rows and capacity {}); {} entries must be refused", p.dlog(1), 1usize << p.dlog(1), cap, n);
            let t0 = std::time::Instant::now(); let r = d.try_append(&items, true); let el = t0.elapsed();
            println!("bigbatch: over: try_append returned None={} after {:?}; the batch class is {} > j(g-1) = {}; unchanged={}", r.is_none(), el, { let mut i = 0; while (p.b << p.j(i)) < n { i += 1; } i }, p.j(p.g - 1), d.epoch == 0 && d.seq == 0 && d.count() == 0); }
        "mid" => { assert!(p.ok()); let cap = top_cap(&p); let n = 32769usize;
            println!("bigbatch: mid: rho=2 a=7 j0=1 g=2 b=1, capacity {}; {} entries (cannot be placed; batch class 3, 2^22 slots, 6 columns of 2^24 points; measured 12.5 s, needs more than 2 GB)", cap, n);
            let mut d = Dict::new(p); let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("m{}", k).into_bytes(), b"v".to_vec())).collect();
            let t0 = std::time::Instant::now(); let r = d.try_append(&items, true); let el = t0.elapsed();
            println!("bigbatch: mid: try_append returned None={} after {:?}; unchanged={}", r.is_none(), el, d.epoch == 0 && d.seq == 0 && d.count() == 0); }
        "abort" => { assert!(p.ok()); let cap = top_cap(&p); let n = 4_194_305usize;
            println!("bigbatch: abort: rho=2 a=7 j0=1 g=2 b=1, capacity {}; {} entries: they cannot be placed, but the batch table needs 2^29 slots = {} bytes before the capacity check (aborts under ulimit -v 2000000)", cap, n, (1usize << 29) * std::mem::size_of::<Vec<Entry>>());
            let mut d = Dict::new(p); let items: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("a{}", k).into_bytes(), b"v".to_vec())).collect();
            println!("bigbatch: abort: {} entries built, calling try_append (expect None, not an allocation failure)", items.len());
            let r = d.try_append(&items, true); println!("bigbatch: abort: returned None={} (the reservation did not happen)", r.is_none()); }
        other => println!("bigbatch: unknown case {:?}", other),
    }
}

// ---------------------------------------------------------------------------------------------------------------- 5. the cost of a refusal
/// The prover-side cost of a refused update against an accepted one of the same size, with parameters where a refusal rewrites
/// tables at several levels before the address-full path gives up.  (Measured ratio about 1.0 at these sizes.)
/// usage: reviewj refusecost [ROUNDS]
pub fn refusecost(a: &[String]) {
    let rounds: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(3); table::LIMBS.store(1, Relaxed); quiet_hook();
    let p = Params { rho: 2, a: 2, j0: 2, g: 3, q: 2, b: 2 }; let cap = top_cap(&p);
    let mut rng = Rng(99); let (mut ta, mut tr) = (std::time::Duration::ZERO, std::time::Duration::ZERO);
    for r in 0..rounds {
        let mut fresh = Dict::new(p); let mut hot = Dict::new(p);
        for ep in 0..2 { let it = crate::review_f::mk(&format!("rc{}-{}-", r, ep), ep, 8); let _ = fresh.try_append(&it, true); let _ = hot.try_append(&it, true); }
        let n = 1 + rng.below(4);
        let its_a: Vec<(Vec<u8>, Vec<u8>)> = (0..n).map(|k| (format!("acc{}-{}-{}", r, k, rng.next()).into_bytes(), b"v".to_vec())).collect();
        let its_r: Vec<(Vec<u8>, Vec<u8>)> = (0..(p.b * p.g + 1)).map(|k| (format!("oneaddr{}-", r).into_bytes(), format!("v{}", k).into_bytes())).collect();
        let t0 = std::time::Instant::now(); let x = fresh.try_append(&its_a, true); ta += t0.elapsed();
        let t1 = std::time::Instant::now(); let y = hot.try_append(&its_r, true); tr += t1.elapsed();
        if r == 0 { println!("refusecost: first round: accepted batch of {} -> {}; colliding batch of {} -> {} (capacity {}, top-level count {})", its_a.len(), x.is_some(), its_r.len(), y.is_some(), cap, hot.count()); }
    }
    println!("refusecost: {} rounds: accepted batches {:?}, refused colliding batches {:?}; ratio {:.1}", rounds, ta, tr, tr.as_secs_f64() / ta.as_secs_f64().max(1e-9));
}

// ---------------------------------------------------------------------------------------------------------------- 6. the ledger index at capacity
/// Drive a small ledger until the index cannot take a full flush any more: flushes stop being published, the pending set grows, and
/// the auditor rejects the epoch that would exceed 64 * 2^logb pending tags.  No panic; the auditor's state is left unchanged by the
/// rejected epoch; the server's index digest and the auditor's agree until then.
/// usage: reviewj ledgerfull [EPOCHS]
pub fn ledgerfull(a: &[String]) {
    let epochs: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(120); table::LIMBS.store(1, Relaxed); quiet_hook();
    let p = Params { rho: 2, a: 2, j0: 2, g: 2, q: 2, b: 2 }; let (tb, logb, m) = (40usize, 1usize, 6usize);
    let cap_top = top_cap(&p); let pcap = ledger::max_pending(logb);
    let mut srv = Ledger::new(p, tb, m, logb); let mut aud = Auditor::new(p, tb, logb);
    let (mut published, mut rej, mut bad_digest, mut idx_epoch_changes) = (0usize, 0usize, 0usize, 0usize);
    let mut first_rej: Option<String> = None; let mut last_idx_epoch = 0u64;
    for ep in 0..epochs {
        let items: Vec<(Vec<u8>, Vec<u8>)> = (0..4).map(|k| (format!("lf{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect();
        let msg = srv.append(&items);
        if msg.flush.is_some() { published += 1; }
        let before = (aud.epoch, aud.size, aud.list.len(), aud.index.clone().map(|d| crate::jdigest(&d)));
        match aud.step(&msg) {
            Some(dg) => { if !dg.same(&srv.digest()) { bad_digest += 1; } if let Some(ix) = &aud.index { if ix.epoch != last_idx_epoch { idx_epoch_changes += 1; last_idx_epoch = ix.epoch; } } }
            None => { rej += 1; let after = (aud.epoch, aud.size, aud.list.len(), aud.index.clone().map(|d| crate::jdigest(&d))); first_rej = Some(format!("epoch {}: auditor rejected; its state unchanged={} (pending {} tags, cap {}); the server's pending list has {} tags", ep + 1, before == after, before.2, pcap, srv.list.len())); break }
        }
    }
    let _ = std::panic::take_hook();
    println!("ledgerfull: rho=2 a=2 j0=2 g=2 b=2, tb={} logb={}; index top-level capacity {} (a flush inserts the whole pending set below the cut or is not published); pending cap 64*2^{}={}", tb, logb, cap_top, logb, pcap);
    println!("ledgerfull: published flushes {}, auditor rejections {}, epochs whose digest disagreed with the server {}, index epoch changes {}", published, rej, bad_digest, idx_epoch_changes);
    if let Some(x) = first_rej { println!("ledgerfull: {}", x); }
}

// ---------------------------------------------------------------------------------------------------------------- 7. the tag decoder's length bound
/// Honest Elias-Fano lists must always round trip, and the new bound n*(l+1) <= 8*(len-5) must never reject an honest encoding.  All
/// lists over 2^tb tags for tb <= 4; random lists for tb <= 12 and for the production tb 33..=40 (jumps, extremes, duplicates); then
/// crafted headers whose count the data cannot hold (they must be rejected without reserving the vector).
/// usage: reviewj efx
pub fn efx(_a: &[String]) {
    let mut rng = Rng(0xEF0F0F); let (mut round, mut bad, mut bound_bad) = (0usize, 0usize, 0usize);
    for tb in 0..=4usize { let ntags = 1usize << tb;
        for mask in 0u64..(1u64 << ntags) { let tags: Vec<u64> = (0..ntags).filter(|i| (mask >> i) & 1 == 1).map(|i| i as u64).collect();
            let enc = ledger::ef_encode(&tags, tb); if enc.len() >= 5 && tags.len() * (enc[4] as usize + 1) > (enc.len() - 5) * 8 { bound_bad += 1; }
            match ledger::ef_decode(&enc, tb) { Some(back) if back == tags => round += 1, _ => { bad += 1; if bad <= 5 { println!("efx: round trip failed tb={} tags={:?}", tb, tags); } } } } }
    for _ in 0..20000 { let tb = 1 + rng.below(12); let n = rng.below(40); let mut tags: Vec<u64> = Vec::new(); let mut t = rng.next() & ((1u64 << tb) - 1);
        for _ in 0..n { tags.push(t); let span = (1u64 << tb) / 4; let step = 1 + (rng.next() % span.max(1)); t = t.saturating_add(step); if t >> tb != 0 { break; } }
        let enc = ledger::ef_encode(&tags, tb); if enc.len() >= 5 && tags.len() * (enc[4] as usize + 1) > (enc.len() - 5) * 8 { bound_bad += 1; }
        match ledger::ef_decode(&enc, tb) { Some(back) if back == tags => round += 1, _ => { bad += 1; if bad <= 5 { println!("efx: random round trip failed tb={} n={}", tb, tags.len()); } } } }
    for _ in 0..400 { let tb = 33 + rng.below(8); let n = rng.below(2000); let mut tags: Vec<u64> = Vec::new(); let mut t = 0u64;
        for k in 0..n { tags.push(t); let step = if k % 97 == 0 { 1 + (rng.next() % (1u64 << (tb - 1))) } else { 1 + (rng.next() % 1024) }; t = t.saturating_add(step); if t >> tb != 0 { break; } }
        let enc = ledger::ef_encode(&tags, tb); if enc.len() >= 5 && tags.len() * (enc[4] as usize + 1) > (enc.len() - 5) * 8 { bound_bad += 1; }
        match ledger::ef_decode(&enc, tb) { Some(back) if back == tags => round += 1, _ => { bad += 1; if bad <= 5 { println!("efx: production round trip failed tb={} n={}", tb, tags.len()); } } } }
    for _ in 0..2000 { let tb = 1 + rng.below(10); let mut tags: Vec<u64> = Vec::new(); let mut t = rng.next() & ((1u64 << tb) - 1);
        for _ in 0..rng.below(20) { tags.push(t); tags.push(t); if rng.below(2) == 0 { t = (t + 1 + rng.next() % 3) & ((1u64 << tb) - 1); } } tags.sort_unstable();
        let enc = ledger::ef_encode(&tags, tb); if enc.len() >= 5 && tags.len() * (enc[4] as usize + 1) > (enc.len() - 5) * 8 { bound_bad += 1; }
        match ledger::ef_decode(&enc, tb) { Some(back) if back == tags => round += 1, _ => { bad += 1; if bad <= 5 { println!("efx: duplicate round trip failed tb={} tags={:?}", tb, tags); } } } }
    for (n, l, len) in [( u32::MAX as usize, 1usize, 1000usize), (1_000_000, 0, 100), (4 * 100 + 1, 1, 100), (1u64 as usize, 62, 1_000_000)] {
        let mut b = vec![0u8; 5 + len]; b[..4].copy_from_slice(&(n as u32).to_le_bytes()); b[4] = l as u8;
        let t0 = std::time::Instant::now(); let r = ledger::ef_decode(&b, 62);
        println!("efx: crafted header n={} l={} payload {} bytes -> rejected={} in {:?}", n, l, len, r.is_none(), t0.elapsed());
    }
    for tb in [0usize, 1, 2] { let enc = ledger::ef_encode(&[], tb); println!("efx: empty list tb={} encodes to {} bytes, decodes to {:?}", tb, enc.len(), ledger::ef_decode(&enc, tb)); }
    println!("efx: honest round trips {}, failures {}, honest encodings violating the bound {}", round, bad, bound_bad);
}

// ---------------------------------------------------------------------------------------------------------------- 8. the legacy switches
/// Honest transitions, skip proofs and full audits under the legal global switches, prover and verifier with the same switches:
/// default, SHARED_OFF, LAYER_PINS_OFF, both, FULL_AUDITS, SHARED_OFF + FULL_AUDITS.
/// usage: reviewj modes
pub fn modes(_a: &[String]) {
    table::LIMBS.store(1, Relaxed); quiet_hook();
    let cases: [(&str, bool, bool, bool); 6] = [("default", false, false, false), ("SHARED_OFF", true, false, false), ("LAYER_PINS_OFF", false, true, false), ("both off", true, true, false), ("FULL_AUDITS", false, false, true), ("SHARED_OFF+FULL_AUDITS", true, false, true)];
    for (name, shared_off, layer_off, full) in cases {
        dict::SHARED_OFF.store(shared_off, Relaxed); fri::LAYER_PINS_OFF.store(layer_off, Relaxed); dict::FULL_AUDITS.store(full, Relaxed);
        let p = Params { rho: 2, a: 2, j0: 2, g: 3, q: 2, b: 3 };
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut d = Dict::new(p); let mut prev: Option<Digest> = None; let (mut ntr, mut oktr) = (0usize, 0usize);
            let (mut snaps, mut digs): (Vec<Dict>, Vec<Digest>) = (Vec::new(), Vec::new());
            for (ep, sz) in [7usize, 0, 4, 0, 11, 2].iter().enumerate() {
                let t = d.try_append(&crate::review_f::mk("md", ep, *sz), ep % 2 == 0).expect("honest append"); let dg = d.digest();
                ntr += 1; oktr += dict::verify_transition(&p, prev.as_ref(), &dg, &t) as usize; snaps.push(d.snapshot()); digs.push(dg.clone()); prev = Some(dg);
            }
            let mut later = snaps[3].clone(); later.strict = true; let sp = later.span_prove(&snaps[1], (&digs[1], &digs[3]), false); let spok = dict::verify_span(&p, &digs[1], &digs[3], &sp);
            let mut x = snaps[4].clone(); x.strict = true; x.rebuild_chain(None); let top = digs[4].top().unwrap(); let au = x.audit(top, true); let auok = dict::verify_full_audit(&p, &digs[4], &au);
            (ntr, oktr, spok, auok, digs[4].lpins.len(), digs[4].pins.iter().flatten().count())
        }));
        match res { Ok((ntr, oktr, spok, auok, nlp, npin)) => println!("modes: {:<22} transitions {}/{} verified, skip proof {}, full audit {} (digest: {} layer pins, {} table pins)", name, oktr, ntr, spok, auok, nlp, npin),
                    Err(e) => println!("modes: {:<22} PANICKED: {} at {}", name, panic_msg(&e), last_at()) }
    }
    dict::SHARED_OFF.store(false, Relaxed); fri::LAYER_PINS_OFF.store(false, Relaxed); dict::FULL_AUDITS.store(false, Relaxed);
    let _ = std::panic::take_hook();
}

// ---------------------------------------------------------------------------------------------------------------- 9. one address at the top level
/// Labels whose addresses agree in the j(g-1) bits of the top level (an adversary grinds them; the tag is the label hash), one more
/// than b*g entries of the same address: the placement retry in try_append_core climbs level by level and, to try the rare case that
/// the address still fits at the top level, builds the top level's slot vector and tables before it can conclude that it does not.
/// At the edge of the gate the top level has 2^31 slots (48 GiB of slot vectors); the run here uses g = 26 (2^25 slots, LDEs of
/// 2^26 points) and a 2 GB address-space limit, where the retry must abort rather than refuse.
/// usage: reviewj topaddr [G] [B]
pub fn topaddr(a: &[String]) {
    let g: usize = a.first().and_then(|s| s.parse().ok()).unwrap_or(26);
    let b: usize = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(1);
    table::LIMBS.store(1, Relaxed); quiet_hook();
    let p = Params { rho: 1, a: 1, j0: 0, g, q: 1, b }; assert!(p.ok());
    let jt = p.j(p.g - 1); let mask: u32 = if jt >= 32 { u32::MAX } else { (1u32 << jt) - 1 }; let want = 0x1234_567u32 & mask;
    let need = p.b * p.g + 1;
    println!("topaddr: rho=1 a=1 j0=0 g={} b={} (legal; top level j={} with 2^{} slots = {} bytes of slot vectors); grinding {} labels whose address agrees in the low {} bits with {:x}", g, b, jt, jt, (1usize << jt) * std::mem::size_of::<Vec<Entry>>(), need, jt, want);
    let t0 = std::time::Instant::now();
    let found: std::sync::Mutex<Vec<Vec<u8>>> = std::sync::Mutex::new(Vec::new()); let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| { for tid in 0..4u64 { let found = &found; let stop = &stop;
        s.spawn(move || { let mut k = tid; let mut local: Vec<Vec<u8>> = Vec::new();
            while !stop.load(Relaxed) { let l = format!("tl-{}", k).into_bytes(); k += 4;
                if table::label_id(&l).1 & mask == want { local.push(l); let mut f = found.lock().unwrap(); if f.len() + local.len() >= need { stop.store(true, Relaxed); f.extend(local.drain(..)); break; } } }
            found.lock().unwrap().extend(local); }); } });
    let labels = std::mem::take(&mut *found.lock().unwrap()); let el = t0.elapsed();
    println!("topaddr: {} labels with the same {} address bits found in {:?} (about {} hashes per label)", labels.len(), jt, el, 1u64 << jt);
    let labels: Vec<Vec<u8>> = labels.into_iter().take(need).collect(); assert_eq!(labels.len(), need);
    let items: Vec<(Vec<u8>, Vec<u8>)> = labels.iter().enumerate().map(|(k, l)| (l.clone(), format!("v{}", k).into_bytes())).collect();
    let mut d = Dict::new(p);
    println!("topaddr: appending {} updates of one address (b*g+1 = {}): the capacity loop stops at level {}, the address fits b = {} entries per level, so the retry climbs to level {}; try_append must return None with the dictionary unchanged", items.len(), need, { let mut acc = need; let mut i = 0; while acc <= (p.b << p.j(i)) / 4 { i += 1; } i }, b, g - 1);
    let t1 = std::time::Instant::now(); let r = d.try_append(&items, true); let el2 = t1.elapsed();
    println!("topaddr: try_append returned None={} after {:?}; epoch {} seq {} count {} (unchanged={})", r.is_none(), el2, d.epoch, d.seq, d.count(), d.epoch == 0 && d.seq == 0 && d.count() == 0);
}
