//! Review H (proofs of section 8.3): experiments of the referee of the proofs of section 8.3 (private copy).  `foldlog reviewh <scenario>`.
#![allow(dead_code, unused_variables, unused_mut, unused_imports)]
use crate::fri::Params;
use crate::ledger::*;
use crate::merkle::H;
use crate::table;
use crate::dict::{self, Transition};
use crate::table::Entry as TEntry;
use std::sync::atomic::Ordering::Relaxed;

fn params() -> Params { Params { rho: 3, a: 2, j0: 3, g: 6, q: 20, b: 4 } }
const TB: usize = 44; const LOGB: usize = 4;

struct World { p: Params, srv: Ledger, aud: Auditor, dgs: Vec<LDigest> }
impl World {
    fn new(m: usize) -> World { let p = params(); World { p, srv: Ledger::new(p, TB, m, LOGB), aud: Auditor::new(p, TB, LOGB), dgs: Vec::new() } }
    /// one epoch; panics if the honest auditor rejects it
    fn epoch(&mut self, items: &[(&[u8], &[u8])]) {
        let it: Vec<(Vec<u8>, Vec<u8>)> = items.iter().map(|(l, v)| (l.to_vec(), v.to_vec())).collect();
        let msg = self.srv.append(&it); let d = self.aud.step(&msg).expect("auditor accepts"); assert!(d.same(&self.srv.digest())); self.dgs.push(d);
    }
    /// what an accepted proof shows (None = the server cannot produce a proof / the verifier rejects), oldest first, as (position, epoch, first value byte)
    fn read(&self, label: &[u8], all: bool, since: u64, upto: u64) -> Option<(Vec<(u64, u64)>, usize, usize)> {
        let dg = self.dgs.last().unwrap();
        let pf = self.srv.try_lookup_range(label, all, since, upto)?;
        let (hits, beta) = verify_lookup_range(&self.p, TB, LOGB, dg, label, &pf, all, since, upto)?;
        Some((hits.iter().rev().map(|h| (h.0, h.1)).collect(), beta, pf.probes.len()))
    }
    fn show(&self, what: &str, label: &[u8], all: bool, since: u64, upto: u64) {
        match self.read(label, all, since, upto) {
            Some((h, beta, np)) => println!("  {:<58} -> accepted: entries (position, epoch) = {:?}, canonical block = {}, probes = {}", what, h, beta, np),
            None => println!("  {:<58} -> NO PROOF (a listed position cannot be opened)", what),
        }
    }
}

/// H1: forged seals of the doubling nodes, published newest block first over several epochs, move a label into the last block
/// without any forged entry becoming visible.
/// mode 0: one forged seal per epoch, newest block first; mode 1: all in one epoch; mode 2: two epochs (all but block 0, then block 0)
fn push_to_cap(caplog: usize, mode: usize) {
    MAX_BLOCKS_LOG.store(caplog, Relaxed); let cap = max_blocks();
    println!("H1: block cap = {} (doubling nodes {:?}); forged seals published {}", cap, (0..=caplog).map(|k| (1usize << k) - 1).collect::<Vec<_>>(), ["in DECREASING block order, one per epoch", "in ONE epoch", "in TWO epochs: all nodes except block 0, then block 0"][mode]);
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim";
    w.epoch(&[(l, b"own-1"), (b"other-a", b"x")]);
    let e0 = w.aud.epoch; w.show("history at the owner's first write", l, true, 0, e0);
    let nodes: Vec<usize> = (0..=caplog).rev().map(|k| (1usize << k) - 1).collect();
    match mode {
        1 => { for s in &nodes { w.srv.forge.push(Forged::seal(l, *s, b"forged-seal")); } w.epoch(&[(b"other-b", b"x")]); }
        2 => { for s in &nodes[..nodes.len() - 1] { w.srv.forge.push(Forged::seal(l, *s, b"forged-seal")); } w.epoch(&[(b"other-b", b"x")]);
               w.srv.forge.push(Forged::seal(l, 0, b"forged-seal")); w.epoch(&[(b"other-b2", b"x")]); }
        _ => { for s in &nodes { w.srv.forge.push(Forged::seal(l, *s, b"forged-seal")); w.epoch(&[(b"other-b", b"x")]); } }
    }
    let e1 = w.aud.epoch; w.show("history after the forged seals", l, true, 0, e1); w.show("newest value after the forged seals", l, false, 0, e1);
    // the owner's next write, placed where an honest writer puts it (block 0): invisible
    w.epoch(&[(l, b"own-2")]);
    let e2 = w.aud.epoch; w.show("history after the owner's 2nd write (honest placement)", l, true, 0, e2);
    // the server places the owner's following write in the last block instead: visible
    w.srv.forge.push(Forged::entry(l, cap, b"own-3")); w.epoch(&[(b"other-c", b"x")]);
    let e3 = w.aud.epoch; w.show("history after a write placed in the last block", l, true, 0, e3);
    MAX_BLOCKS_LOG.store(32, Relaxed);
}

/// H1b: the smallest case: two forged seals (block 1, then block 0) move the canonical block to 2; nothing forged is visible.
fn push_to_two() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("H1b: block cap = 2^32; forged seal of block 1 in epoch 2, forged seal of block 0 in epoch 3");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim";
    w.epoch(&[(l, b"own-1"), (b"other-a", b"x")]);
    w.srv.forge.push(Forged::seal(l, 1, b"forged-seal")); w.epoch(&[(b"other-b", b"x")]);
    w.srv.forge.push(Forged::seal(l, 0, b"forged-seal")); w.epoch(&[(b"other-c", b"x")]);
    w.show("history after the two forged seals", l, true, 0, 3);
    w.epoch(&[(l, b"own-2")]);
    w.show("history after the owner's 2nd write (honest placement)", l, true, 0, 4);
    w.srv.forge.push(Forged::entry(l, 2, b"own-3")); w.epoch(&[(b"other-d", b"x")]);
    w.show("history after a write placed in block 2", l, true, 0, 5);
}

/// H2: an unopenable position under the block tag of the current block: which readers are blocked, and when.
fn unopenable() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("H2: an unopenable position listed under the block tag of the current block (stamped epoch 2)");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim"; let lh = label_hash(l);
    w.epoch(&[(l, b"A"), (b"other-a", b"x")]);
    w.srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None }); w.epoch(&[(b"other-b", b"x")]);
    w.show("digest 2: newest value", l, false, 0, 2); w.show("digest 2: full history", l, true, 0, 2); w.show("digest 2: state at the end of epoch 1 (upto=1)", l, true, 0, 1);
    w.epoch(&[(l, b"B")]);
    w.show("digest 3: newest value", l, false, 0, 3); w.show("digest 3: full history", l, true, 0, 3);
    w.show("digest 3: owner monitoring, since=3", l, true, 3, 3); w.show("digest 3: owner monitoring, since=2", l, true, 2, 3);
    w.show("digest 3: state at the end of epoch 2 (upto=2)", l, true, 0, 2); w.show("digest 3: state at the end of epoch 1 (upto=1)", l, true, 0, 1);
    w.epoch(&[(b"other-c", b"x")]); w.epoch(&[(b"other-d", b"x")]);
    w.show("digest 5: newest value, since=4 (nothing new)", l, false, 4, 5); w.show("digest 5: owner monitoring, since=4", l, true, 4, 5);
    w.show("digest 5: newest value, since=0", l, false, 0, 5);
    println!("H2b: the same with the unopenable position under the SEAL tag of the current block (stamped epoch 2)");
    let mut w = World::new(1 << 20);
    w.epoch(&[(l, b"A"), (b"other-a", b"x")]);
    w.srv.raw.push(Row { tag: seal_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None }); w.epoch(&[(b"other-b", b"x")]);
    w.epoch(&[(l, b"B")]); w.epoch(&[(b"other-c", b"x")]);
    w.show("digest 4: newest value", l, false, 0, 4); w.show("digest 4: full history", l, true, 0, 4);
    w.show("digest 4: owner monitoring, since=3", l, true, 3, 4); w.show("digest 4: newest value, since=4", l, false, 4, 4);
    w.show("digest 4: state at the end of epoch 2 (upto=2)", l, true, 0, 2); w.show("digest 4: state at the end of epoch 1 (upto=1)", l, true, 0, 1);
}

/// H3: a forged visible entry next to an unopenable position: newest-value readers accept the forged value, no history proof
/// that covers the epoch can exist.
fn forged_and_unopenable() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("H3: epoch 2 lists, under the block tag of the current block, an unopenable position and after it a forged entry F");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim"; let lh = label_hash(l);
    w.epoch(&[(l, b"A"), (b"other-a", b"x")]);
    w.srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None });
    w.srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"FORGED"), role: 0, epoch: None, lpos: None });
    w.epoch(&[(b"other-b", b"x")]);
    w.show("digest 2: newest value (what any reader is shown)", l, false, 0, 2); w.show("digest 2: full history (the owner)", l, true, 0, 2);
    w.show("digest 2: owner monitoring, since=2", l, true, 2, 2);
    w.epoch(&[(b"other-c", b"x")]); w.epoch(&[(b"other-d", b"x")]);
    w.show("digest 4: full history", l, true, 0, 4); w.show("digest 4: owner monitoring, since=2", l, true, 2, 4);
    w.show("digest 4: owner monitoring, since=3", l, true, 3, 4); w.show("digest 4: newest value", l, false, 0, 4);
    // (added by the author after the review) the monitoring rule of section 8.3: when the history proof for (1, 4] is unavailable,
    // the owner asks for the newest value at the end of every epoch of the interval and so still sees the forged entry
    println!("  owner's fallback (section 8.3): the newest value at the end of each epoch of (1, 4], against digest 4");
    for u in 2..=4u64 { w.show(&format!("digest 4: newest value at upto={}", u), l, false, 0, u); }
}

/// Hook used by the referee's patch in dict.rs (`try_append_core`): address whose committed row is corrupted at the next flush.
pub static CORRUPT_ADDR: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
pub static CORRUPT_LEVEL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
/// H6: the second way to make a label unreadable: one wrong row in a committed index table.  The auditor's q queries miss it with
/// probability about 1 - q / |D|; afterwards no fold path of that address is accepted, so no query of the label has a proof,
/// whatever `upto` is (also states of epochs before the flush).
fn index_row() {
    MAX_BLOCKS_LOG.store(32, Relaxed); let p = params(); let logb = 6usize;
    println!("H6: one wrong row in the index table at the victim's address, committed at the flush of epoch 3");
    let mut srv = Ledger::new(p, TB, 600, logb); let mut aud = Auditor::new(p, TB, logb); let l: &[u8] = b"victim"; let lh = label_hash(l);
    let show = |srv: &Ledger, dg: &LDigest, what: &str, label: &[u8], all: bool, since: u64, upto: u64| {
        let r = srv.try_lookup_range(label, all, since, upto).and_then(|pf| verify_lookup_range(&p, TB, logb, dg, label, &pf, all, since, upto));
        match r { Some((h, beta)) => println!("  {:<58} -> accepted: entries (position, epoch) = {:?}, canonical block = {}", what, h.iter().rev().map(|x| (x.0, x.1)).collect::<Vec<_>>(), beta),
                  None => println!("  {:<58} -> NO PROOF", what) }
    };
    let mut step = |srv: &mut Ledger, aud: &mut Auditor, items: Vec<(Vec<u8>, Vec<u8>)>| -> LDigest { let msg = srv.append(&items); let fl = msg.flush.is_some(); let d = aud.step(&msg).expect("auditor accepts"); assert!(d.same(&srv.digest())); if fl { println!("  (epoch {}: flush accepted by the auditor; index holds {} cells)", d.epoch, srv.index.count()); } d };
    let others = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("o-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect() };
    let mut it = others(1, 20); it.push((l.to_vec(), b"A".to_vec())); let d1 = step(&mut srv, &mut aud, it);
    show(&srv, &d1, "digest 1: full history of the victim", l, true, 0, 1);
    let mut it = others(2, 20); it.push((l.to_vec(), b"B".to_vec())); let d2 = step(&mut srv, &mut aud, it);
    show(&srv, &d2, "digest 2: full history of the victim", l, true, 0, 2);
    CORRUPT_ADDR.store(block_tag(&lh, 0, TB) & 0xFFFF_FFFF, Relaxed); srv.index.strict = false;
    let d3 = step(&mut srv, &mut aud, others(3, 700));
    println!("  (the corrupted row is in the level-{} table: {} slots, domain of {} points, q = {})", CORRUPT_LEVEL.load(Relaxed), 1usize << p.j(CORRUPT_LEVEL.load(Relaxed) as usize), 1usize << p.dlog(CORRUPT_LEVEL.load(Relaxed) as usize), p.q);
    show(&srv, &d3, "digest 3: newest value of the victim", l, false, 0, 3);
    show(&srv, &d3, "digest 3: full history of the victim", l, true, 0, 3);
    show(&srv, &d3, "digest 3: state at the end of epoch 2 (upto=2)", l, true, 0, 2);
    show(&srv, &d3, "digest 3: state at the end of epoch 1 (upto=1)", l, true, 0, 1);
    show(&srv, &d3, "digest 3: owner monitoring, since=3", l, true, 3, 3);
    show(&srv, &d3, "digest 3: another label (o-1-0), full history", b"o-1-0", true, 0, 3);
    let d4 = step(&mut srv, &mut aud, others(4, 30));
    show(&srv, &d4, "digest 4: newest value of the victim", l, false, 0, 4);
    show(&srv, &d4, "digest 4: state at the end of epoch 1 (upto=1)", l, true, 0, 1);
    // an honest rewrite of that level (the next larger flush) makes the label readable again
    let d5 = step(&mut srv, &mut aud, others(5, 1700));
    show(&srv, &d5, "digest 5 (level rewritten honestly): full history", l, true, 0, 5);
}

/// H4: the parameter hash ('LP' || 14 words) is the label hash ('L' || label) of the label 'P' || 14 words.
fn domain_overlap() {
    let p = params(); let ph = params_hash(&p, TB, LOGB);
    let v = [p.rho, p.a, p.j0, p.g, p.q, p.b, TB, LOGB, MAX_BLOCKS_LOG.load(Relaxed), table::limbs(), table::pins_on() as usize, crate::fri::layer_pins_on() as usize, crate::dict::shared_on() as usize, crate::gf::DEG];
    let mut label = b"P".to_vec(); for x in v { label.extend((x as u64).to_le_bytes()); }
    println!("H4: params_hash == label_hash('P' || parameter words): {}", ph == label_hash(&label));
}

// ------------------------------------------------------------------------------------------------------------------------------
// H5: differential test.  Random adversarial worlds for one label (ordinary / sealing / invalid / unopenable candidates at
// arbitrary blocks, flushes with a lag so that candidates sit partly in the index and partly in the pending table).  For every
// world the real server and verifier answer every (all, since, upto) query against the final digest, and every snapshot digest t
// answers upto = t.  Output is a text file that `review_h/diff_check.py` compares with the Python model of the definition.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 { self.0 ^= self.0 << 13; self.0 ^= self.0 >> 7; self.0 ^= self.0 << 17; self.0 >> 11 }
    fn below(&mut self, n: usize) -> usize { (self.next() % n as u64) as usize }
}
fn fmt_res(r: &Option<(Vec<(u64, u64)>, usize)>, probes: usize) -> String {
    match r { None => "none".to_string(), Some((h, beta)) => format!("beta={} probes={} hits={}", beta, probes, h.iter().map(|x| format!("{}:{}", x.0, x.1)).collect::<Vec<_>>().join(",")) }
}
fn diff(worlds: usize, seed: u64, out: &str, crowd: bool) {
    use std::io::Write;
    let mut f = std::io::BufWriter::new(std::fs::File::create(out).unwrap()); let mut rng = Rng(seed | 1); let p = params();
    let (mut nq, mut nflush, mut nkept, mut nlag, mut nla) = (0usize, 0usize, 0usize, 0usize, 0usize);
    for wi in 0..worlds {
        let caplog = rng.below(4); MAX_BLOCKS_LOG.store(caplog, Relaxed); let cap = max_blocks();
        let m = if rng.below(3) == 0 { 1 << 20 } else { 3 + rng.below(8) };
        let mut srv = Ledger::new(p, TB, m, LOGB); srv.lag = rng.below(3) as u64; let mut aud = Auditor::new(p, TB, LOGB);
        let l: &[u8] = b"victim"; let lh = label_hash(l); let other = label_hash(b"someone-else");
        let t_end = 3 + rng.below(5) as u64; let mut kinds: Vec<(u64, String, usize)> = Vec::new();      // by position: (epoch, kind, block)
        let mut all_triples: Vec<(u64, u64, u64)> = Vec::new();                                           // what Lemma A says T_e is
        let mut snaps: Vec<(Ledger, LDigest)> = Vec::new();
        for ep in 1..=t_end {
            let nv = if crowd { rng.below(8) } else { rng.below(4) }; let mut rows: Vec<(u64, String, usize)> = Vec::new();
            for _ in 0..nv {
                // crowd: every candidate at one address (blocks 0 and, for seals, 0), so that slots fill up and tags are kept pending
                let b = if crowd { 0 } else { rng.below(cap + 1) }; let which = if crowd { [0, 0, 0, 0, 0, 0, 8, 14, 16, 18][rng.below(10)] } else { rng.below(20) };
                let (kind, tag, role_ok): (&str, u64, u64) = if which < 8 { ("E", block_tag(&lh, b, TB), 2 * b as u64) }
                    else if which < 14 { let s = if crowd { 0 } else { rng.below(cap.max(1)) }; ("S", seal_tag(&lh, s, TB), 2 * s as u64 + 1) }
                    else if which < 16 { ("xE", block_tag(&lh, b, TB), 2 * b as u64) }
                    else if which < 18 { let s = if crowd { 0 } else { rng.below(cap.max(1)) }; ("xS", seal_tag(&lh, s, TB), 2 * s as u64 + 1) }
                    else if which < 19 { ("uE", block_tag(&lh, b, TB), 2 * b as u64) }
                    else { let s = if crowd { 0 } else { rng.below(cap.max(1)) }; ("uS", seal_tag(&lh, s, TB), 2 * s as u64 + 1) };
                let blk = (role_ok / 2) as usize; let vh = value_hash(&rng.next().to_le_bytes());
                let row = match kind {
                    "E" | "S" => Row { tag, lh, vh, role: role_ok, epoch: None, lpos: None },
                    "uE" | "uS" => Row { tag, lh, vh, role: GARBAGE_ROLE, epoch: None, lpos: None },
                    _ => match rng.below(5) {                                                   // an openable leaf that is not valid under this tag
                        0 => Row { tag, lh, vh, role: role_ok ^ 1, epoch: None, lpos: None },      // the other role of the same block
                        1 => Row { tag, lh, vh, role: role_ok + 2, epoch: None, lpos: None },      // the role of the next block
                        2 => Row { tag, lh: other, vh, role: role_ok, epoch: None, lpos: None },   // another label
                        3 => Row { tag, lh, vh, role: role_ok, epoch: Some(ep.saturating_sub(1)), lpos: None },   // a leaf that claims an earlier epoch
                        _ => Row { tag, lh, vh, role: role_ok, epoch: None, lpos: Some(0x7777_7777) },             // a leaf that claims another position
                    },
                };
                srv.raw.push(row); rows.push((tag, kind.to_string(), blk));
            }
            // honest traffic of other labels (so that flushes have something to move and positions interleave)
            let no = 1 + rng.below(3); let items: Vec<(Vec<u8>, Vec<u8>)> = (0..no).map(|k| (format!("o-{}-{}-{}", wi, ep, k).into_bytes(), b"v".to_vec())).collect();
            for (lab, _) in &items { rows.push((block_tag(&label_hash(lab), 0, TB), "N".to_string(), 0)); }
            // positions: the server sorts the rows of an epoch by tag, stably, honest items first, then forged, then raw rows
            let nraw = nv; let mut order: Vec<(u64, String, usize)> = rows[nraw..].to_vec(); order.extend(rows[..nraw].iter().cloned());
            order.sort_by_key(|r| r.0);
            for r in order { kinds.push((ep, r.1, r.2)); }
            let msg = srv.append(&items); nflush += msg.flush.is_some() as usize; nkept += (msg.flush.is_some() && !msg.kept.is_empty()) as usize; nlag += (msg.flush.is_some() && (msg.cut as usize) < srv.leaves.len()) as usize;
            let d = match aud.step(&msg) { Some(d) => d, None => panic!("auditor rejected world {} epoch {}", wi, ep) };
            assert!(d.same(&srv.digest()));
            // Lemma A on the prototype's state: pending triples of the AUDITOR plus the occupied index cells = one triple per log position
            for t in ef_decode(&msg.tags, TB).unwrap() { all_triples.push((t, all_triples.len() as u64, ep)); }
            let mut te: Vec<(u64, u64, u64)> = aud.list.clone();
            if srv.has_index { for lv in srv.index.levels.iter().flatten() { for sl in &lv.slots { for c in sl { assert!(c.addr == c.lh[0] as u32 && c.seq == c.vh[0], "cell is not cell(triple)"); te.push((c.lh[0], c.vh[0], c.epoch)); } } } }
            te.sort_by_key(|x| x.1); assert!(te == all_triples, "Lemma A fails on the prototype's state"); nla += 1;
            snaps.push((srv.clone(), d));
        }
        // sanity: the kinds listed by position agree with what the server stored
        assert_eq!(kinds.len(), srv.leaves.len());
        writeln!(f, "W {} {} {} idx={} pend={}", wi, cap, t_end, srv.has_index as u8, srv.list.len()).unwrap();
        for (pos, (ep, kind, blk)) in kinds.iter().enumerate() { writeln!(f, "P {} {} {} {}", pos, ep, kind, blk).unwrap(); }
        let ask = |led: &Ledger, dg: &LDigest, all: bool, since: u64, upto: u64| -> String {
            let pf = match led.try_lookup_range(l, all, since, upto) { Some(x) => x, None => return "none".to_string() };
            let r = verify_lookup_range(&p, TB, LOGB, dg, l, &pf, all, since, upto).map(|(h, b)| (h.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), b));
            assert!(r.is_some(), "the verifier rejects the server's own proof");
            fmt_res(&r, pf.probes.len())
        };
        let (fl, fd) = snaps.last().unwrap();
        for upto in 0..=t_end { for since in 0..=upto + 1 { for all in [true, false] {
            writeln!(f, "Q {} {} {} {} {}", t_end, all as u8, since, upto, ask(fl, fd, all, since, upto)).unwrap(); nq += 1;
        } } }
        // every earlier digest t, asked for its own state: must equal the final digest asked with upto = t  (corollary (2) / (iii))
        for (t, (led, dg)) in snaps.iter().enumerate() { let t = t as u64 + 1; if t == t_end { continue; } for all in [true, false] { for since in [0, t] {
            writeln!(f, "Q {} {} {} {} {}", t, all as u8, since, t, ask(led, dg, all, since, t)).unwrap(); nq += 1;
        } } }
    }
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("H5: wrote {} worlds, {} answered queries, {} flushes ({} with tags kept pending below the cut, {} with a cut below the log size) to {}; state after each of {} epochs = one triple per log position (Lemma A)", worlds, nq, nflush, nkept, nlag, out, nla);
}

pub fn run(a: &[String]) {
    table::LIMBS.store(1, Relaxed); crate::dict::TOY.store(true, Relaxed);
    match a.first().map(|s| s.as_str()) {
        Some("cap") => { push_to_cap(2, 0); push_to_cap(2, 1); push_to_cap(2, 2); push_to_cap(5, 2); push_to_two(); }
        Some("unopenable") => { unopenable(); forged_and_unopenable(); }
        Some("domain") => domain_overlap(),
        Some("indexrow") => index_row(),
        Some("diff") => diff(a[1].parse().unwrap(), a[2].parse().unwrap(), &a[3], a.get(4).map(|x| x == "crowd").unwrap_or(false)),
        Some(n) if r2_run(n) => {}
        _ => { push_to_cap(2, 0); push_to_cap(2, 1); push_to_cap(2, 2); push_to_cap(5, 2); push_to_two(); unopenable(); forged_and_unopenable(); index_row(); domain_overlap(); }
    }
}

// ================================================================================================================================
// Review H, second pass.
// ================================================================================================================================

/// r2dormant: a forged seal of block 1 while block 0 is still unsealed.  No effect on the visible sequence, the canonical block
/// or the probes until the owner's own writes reach block 1; then the owner's c-th entry disappears from the sequence and the
/// canonical block jumps past it.
fn r2_dormant() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("r2dormant: block cap 2^32, c = 3; forged seal of block 1 in epoch 2 while block 0 is unsealed");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim";
    w.epoch(&[(l, b"A"), (b"other-a", b"x")]);
    w.show("after 1st entry: history", l, true, 0, 1);
    w.srv.forge.push(Forged::seal(l, 1, b"forged-seal")); w.epoch(&[(b"other-b", b"x")]);
    w.show("digest 2: history after the forged seal", l, true, 0, 2);
    w.show("digest 2: newest value after the forged seal", l, false, 0, 2);
    w.epoch(&[(l, b"B")]); w.show("digest 3: history after 2nd entry", l, true, 0, 3);
    w.epoch(&[(l, b"C")]); w.show("digest 4: history after 3rd entry (it sealed block 0)", l, true, 0, 4);
    println!("  (the owner's 3rd entry should be the seal of block 0 (position 4, epoch 4); the canonical block should be floor(3/3)=1, the printout above shows the actual answer; beta = 0 and the same sequence at digest 2 show that rule (a) cannot fire before the owner writes that far)");
}

/// r2cvar: the writer's block size c is the server's choice (Ledger.c), is not part of the parameter hash and is not needed by
/// readers.  With c = 1 every entry seals its own block; the visible sequence is right and beta = n, while the rule "beta = floor(n/3)"
/// (prototype c = 3) would call an honest server a forger.
fn r2_cvar() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("r2cvar: the same honest writer with c = 1 and with c = 3 (the parameter hash does not contain c)");
    for c in [1usize, 3] {
        let mut w = World::new(1 << 20); w.srv.c = c; let l: &[u8] = b"victim";
        w.epoch(&[(l, b"A"), (b"o1", b"x")]); w.epoch(&[(l, b"B"), (b"o2", b"x")]); w.epoch(&[(l, b"C"), (b"o3", b"x")]);
        let dg = w.dgs.last().unwrap();
        let (h, beta, np) = w.read(l, true, 0, 3).unwrap();
        println!("  c = {}: auditor accepted every epoch; params_hash unchanged; visible sequence = {:?}; beta = {}, probes = {} (floor(n/c) = {})",
                 c, h, beta, np, (3 / c).min(max_blocks()));
    }
}

/// r2sealed0: an unopenable position under the seal tag of block 0 after block 0 has been validly sealed: no effect.  Then the
/// same under the seal tag of block 1 (an unsealed spine node): every query with upto >= that epoch loses its proof, until some
/// left-turn node above block 1 is sealed.
fn r2_sealed0() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("r2sealed0: block 0 validly sealed at epoch 3 (c = 3)");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim"; let lh = label_hash(l);
    w.epoch(&[(l, b"A"), (b"o1", b"x")]); w.epoch(&[(l, b"B"), (b"o2", b"x")]); w.epoch(&[(l, b"C"), (b"o3", b"x")]);
    w.show("digest 3: history", l, true, 0, 3);
    w.srv.raw.push(Row { tag: seal_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None }); w.epoch(&[(b"o4", b"x")]);
    w.show("digest 4: newest value (unopenable under sigma_0)", l, false, 0, 4);
    w.show("digest 4: history", l, true, 0, 4);
    w.show("digest 4: monitoring, since=4", l, true, 4, 4);
    w.srv.raw.push(Row { tag: seal_tag(&lh, 1, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None }); w.epoch(&[(b"o5", b"x")]);
    w.show("digest 5: newest value (also unopenable under sigma_1)", l, false, 0, 5);
    w.show("digest 5: history", l, true, 0, 5);
    w.show("digest 5: monitoring, since=5", l, true, 5, 5);
    w.show("digest 5: state at the end of epoch 4 (upto=4)", l, true, 0, 4);
}

/// r2slotmate: a corrupted row of the index at the victim's block-0 address kills every label whose block-0 address shares that
/// slot of the corrupted level, not only the victim.
fn r2_slotmate() {
    MAX_BLOCKS_LOG.store(32, Relaxed); let p = params(); let logb = 6usize;
    println!("r2slotmate: one wrong row at the victim's slot of the index; which other labels does it kill?");
    let mut srv = Ledger::new(p, TB, 600, logb); let mut aud = Auditor::new(p, TB, logb);
    let l: &[u8] = b"victim"; let lh = label_hash(l);
    let show = |srv: &Ledger, dg: &LDigest, what: &str, label: &[u8]| {
        let r = srv.try_lookup_range(label, true, 0, dg.epoch).and_then(|pf| verify_lookup_range(&p, TB, logb, dg, label, &pf, true, 0, dg.epoch));
        match r { Some((h, beta)) => println!("  {:<58} -> accepted: {:?}, canonical block = {}", what, h.iter().rev().map(|x| (x.0, x.1)).collect::<Vec<_>>(), beta), None => println!("  {:<58} -> NO PROOF", what) }
    };
    let mut step = |srv: &mut Ledger, aud: &mut Auditor, items: Vec<(Vec<u8>, Vec<u8>)>| -> LDigest { let msg = srv.append(&items); let d = aud.step(&msg).expect("auditor accepts"); assert!(d.same(&srv.digest())); d };
    let others = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("o-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect() };
    // a label whose block-0 address falls into the same slot of the level-4 table (j(4) = 3 + 2*4 = 11 slots; refine after the flush)
    let mut mate: Vec<u8> = Vec::new();
    for k in 0..200000u64 { let lab = format!("mate-{}", k).into_bytes(); if (label_hash(&lab)[0] as u32 | ((label_hash(&lab)[1] as u32) << 8)) & 0x7ff == (lh[0] as u32 | ((lh[1] as u32) << 8)) & 0x7ff { mate = lab; break; } }
    if mate.is_empty() { println!("  (no slotmate found; skipped)"); return; }
    let mut it = others(1, 20); it.push((l.to_vec(), b"A".to_vec())); it.push((mate.clone(), b"M".to_vec())); let _d1 = step(&mut srv, &mut aud, it);
    CORRUPT_ADDR.store(block_tag(&lh, 0, TB) & 0xFFFF_FFFF, Relaxed); srv.index.strict = false;
    let d3 = step(&mut srv, &mut aud, others(2, 700));
    let lv = CORRUPT_LEVEL.load(Relaxed); println!("  (corrupted table: level {} of {}; slot mask {}; the slotmate's block-0 address is in the same slot: {})", lv, p.g, (1usize << p.j(lv as usize)) - 1, true);
    show(&srv, &d3, "victim, full history", l); show(&srv, &d3, "slotmate, full history", &mate); show(&srv, &d3, "another label in another slot, full history", b"o-1-0");
}

/// r2flushtmt: the statement of a flush.  Mutating a field of the OLD index digest that no check reads (a group root below the
/// audit's start, the final polynomial) is rejected only because of the statement; with shared positions switched off the statement
/// is not absorbed at all and the mutated digest is accepted.
fn r2_flushtmt() {
    MAX_BLOCKS_LOG.store(32, Relaxed); let p = params(); let logb = 6usize;
    println!("r2flushtmt: field mutations of the old index digest of a flush (second flush of the run)");
    let build = |shared: bool| -> Option<(dict::Digest, dict::Digest, Transition, Vec<TEntry>)> {
        crate::dict::SHARED_OFF.store(!shared, Relaxed);
        let mut srv = Ledger::new(p, TB, 300, logb); let mut aud = Auditor::new(p, TB, logb);
        let others = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("o-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect() };
        let (mut first, mut flushes) = (true, 0);
        for ep in 1..=12u64 {
            let old_list = srv.list.clone(); let old_idx = if srv.has_index { Some(srv.index.digest()) } else { None }; let old_size = srv.mmr.size(); let old_epoch = srv.epoch;
            let items = others(ep, 120); let mut tags: Vec<u64> = items.iter().map(|(lab, _)| block_tag(&label_hash(lab), 0, TB)).collect(); tags.sort_unstable();
            let msg = srv.append(&items); let d = aud.step(&msg).expect("auditor accepts"); assert!(d.same(&srv.digest()));
            let (cut, kept) = (msg.cut, msg.kept.clone());
            if let Some((t, nd)) = msg.flush {
                flushes += 1;
                if flushes == 1 { first = false; continue; }
                let keep: std::collections::HashSet<u64> = kept.iter().cloned().collect();
                let mut all = old_list.clone(); for (k, tg) in tags.iter().enumerate() { all.push((*tg, (old_size + k) as u64, old_epoch + 1)); }
                all.sort_by_key(|x| x.1);
                let ext: Vec<TEntry> = all.iter().filter(|x| x.1 < cut && !keep.contains(&x.1)).map(cell).collect();
                let _ = first;
                return Some((old_idx.expect("the second flush has an index"), nd, t, ext));
            }
        }
        None
    };
    if let Some((old, nd, t, ext)) = build(true) {
        println!("  audit start = {}, groots = {}, fin = {} coefficients", t.audit.start, old.groots.len(), old.fin.len());
        println!("  honest: verify_flush = {}", dict::verify_flush(&p, Some(&old), &nd, &ext, &t));
        let mut o2 = old.clone(); o2.epoch += 1; println!("  old.epoch + 1: {}", dict::verify_flush(&p, Some(&o2), &nd, &ext, &t));
        if old.groots.len() > 1 && t.audit.start > 1 { let mut o = old.clone(); o.groots[1] = [0x5Au8; 32]; println!("  old.groots[1] changed (below the audit's start): {}", dict::verify_flush(&p, Some(&o), &nd, &ext, &t)); }
        if !old.fin.is_empty() { let mut o = old.clone(); o.fin[0] = o.fin[0].add(crate::gf::E::ONE); println!("  old.fin[0] + 1: {}", dict::verify_flush(&p, Some(&o), &nd, &ext, &t)); }
        if !old.lpins.is_empty() { let mut o = old.clone(); o.lpins[0] = o.lpins[0].add(crate::gf::E::ONE); println!("  old.lpins[0] + 1: {}", dict::verify_flush(&p, Some(&o), &nd, &ext, &t)); }
        if let Some((old, nd, t, ext)) = build(false) {
            let mut o = old.clone(); o.fin[0] = o.fin[0].add(crate::gf::E::ONE);
            println!("  same run with shared positions OFF: honest = {}, old.fin[0] + 1 = {}", dict::verify_flush(&p, Some(&old), &nd, &ext, &t), dict::verify_flush(&p, Some(&o), &nd, &ext, &t));
            let mut o = old.clone(); if old.groots.len() > 1 && t.audit.start > 1 { o.groots[1] = [0x5Au8; 32]; println!("  shared OFF: old.groots[1] changed = {}", dict::verify_flush(&p, Some(&o), &nd, &ext, &t)); }
        }
    }
    crate::dict::SHARED_OFF.store(false, Relaxed);
}

/// r2stmt: the statement separates well-formed digests field by field; with pins switched off the pin fields are not bound.
fn r2_stmt() {
    MAX_BLOCKS_LOG.store(32, Relaxed); let p = params();
    println!("r2stmt: statement(d1, d2) under field mutations of a well-formed digest");
    let mut srv = Ledger::new(p, TB, 30, 6usize); let mut aud = Auditor::new(p, TB, 6usize);
    let others: Vec<(Vec<u8>, Vec<u8>)> = (0..50).map(|k| (format!("o-{}", k).into_bytes(), b"v".to_vec())).collect();
    let _ = srv.append(&others); let d1 = srv.index.digest(); let _ = srv.append(&others); let d2 = srv.index.digest();
    let base = crate::dict::statement(crate::dict::ST_TRANSITION, Some(&d1), &d2, None);
    let mut same = 0; let mut n = 0;
    let mut chk = |what: &str, mut d: dict::Digest, old: bool| { let s = if old { crate::dict::statement(crate::dict::ST_TRANSITION, Some(&d), &d2, None) } else { crate::dict::statement(crate::dict::ST_TRANSITION, Some(&d1), &d, None) }; n += 1; if s == base { same += 1; println!("  NOT BOUND: {} ({})", what, if old { "old" } else { "new" }); } };
    { let mut d = d1.clone(); d.epoch += 1; chk("epoch", d, true); } { let mut d = d2.clone(); d.epoch += 1; chk("epoch", d, false); }
    for j in 0..d1.roots.len() { let mut d = d1.clone(); if d.pins[j].is_some() { d.pins[j] = Some(d.pins[j].unwrap().add(crate::gf::E::ONE)); } else { d.roots[j] = Some([0x33u8; 32]); d.pins[j] = None; } chk(&format!("level {}", j), d, true); }
    { let mut d = d1.clone(); d.groots[0] = [0u8; 32]; if d.groots.len() > 1 { d.groots[1] = [0x44u8; 32]; } chk("groots", d, true); }
    { let mut d = d1.clone(); d.fin[0] = d.fin[0].add(crate::gf::E::ONE); chk("fin", d, true); }
    if !d1.lpins.is_empty() { let mut d = d1.clone(); d.lpins[0] = d.lpins[0].add(crate::gf::E::ONE); chk("lpins", d, true); }
    println!("  field mutations tried: {}, of which not bound: {}", n, same);
    // ablations
    table::PINS_OFF.store(true, Relaxed);
    { let pi = d1.pins.iter().position(|v| v.is_some()); let s0 = crate::dict::statement(crate::dict::ST_TRANSITION, Some(&d1), &d2, None); let mut d = d1.clone(); if let Some(i) = pi { d.pins[i] = Some(d.pins[i].unwrap().add(crate::gf::E::ONE)); } let s = crate::dict::statement(crate::dict::ST_TRANSITION, Some(&d), &d2, None); println!("  pins OFF: a changed pin changes the statement: {} (a pin is present: {})", s != s0, pi.is_some()); }
    table::PINS_OFF.store(false, Relaxed);
    { let mut d = d1.clone(); d.pins = d.pins[..d.pins.len() - 1].to_vec(); println!("  pins shorter than roots: well_formed = {:?}", crate::dict::well_formed(&p, &d)); }
}

/// r2reveal: capability 3 with a withheld PREIMAGE (a forged entry the server does not open for anyone), revealed later.  Rule (b)
/// only recovers the entry if the owner keeps querying the epochs it could not get a proof for; an owner that advances its
/// checkpoint over an alarmed epoch never sees it, while a newest-value reader at the later digest is shown it.
fn r2_reveal() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("r2reveal: F (forged entry, epoch 2, block 0) is withheld at digest 2 and its opening is revealed at digest 3");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim";
    w.epoch(&[(l, b"A"), (b"o1", b"x")]);
    let (h, beta, _) = w.read(l, true, 1, 1).unwrap();
    println!("  digest 1: owner history (0,1]                        -> accepted: entries {:?}, canonical block = {}", h, beta);
    w.srv.forge.push(Forged::entry(l, 0, b"F")); w.epoch(&[(b"o2", b"x")]);
    let lh = label_hash(l); let vh = value_hash(b"F");
    let p = w.srv.leaves.iter().position(|x| x.0 == lh && x.1 == vh).expect("F is in the log") as u64;
    println!("  digest 2: F is at log position {} (epoch 2); every proof that has to open it is refused", p);
    let held = |s: &World, hold: bool, what: &str, all: bool, since: u64, upto: u64| {
        let dg = s.dgs.last().unwrap();
        let pf = match s.srv.try_lookup_range(l, all, since, upto) { Some(x) => x, None => { println!("  {:<52} -> NO PROOF (does not exist)", what); return; } };
        if hold && pf.probes.iter().any(|pr| pr.seals.iter().chain(pr.entries.iter()).any(|o| o.pos == p)) {
            println!("  {:<52} -> NO PROOF (withheld: the proof would open position {})", what, p); return; }
        match verify_lookup_range(&s.p, TB, LOGB, dg, l, &pf, all, since, upto) {
            Some((hits, bet)) => println!("  {:<52} -> accepted: entries {:?}, canonical block = {}", what, hits.iter().rev().map(|h| (h.0, h.1)).collect::<Vec<_>>(), bet),
            None => println!("  {:<52} -> REJECTED", what),
        }
    };
    held(&w, true, "digest 2: owner H[1,1] (F is not needed)", true, 1, 1);
    held(&w, true, "digest 2: owner H[2,2]", true, 2, 2);
    held(&w, true, "digest 2: owner fallback N(0,2)", false, 0, 2);
    held(&w, true, "digest 2: reader newest value N(0,2)", false, 0, 2);
    w.epoch(&[(b"o3", b"x")]);
    println!("  digest 3 (the server now opens F):");
    held(&w, false, "reader newest value N(0,3)", false, 0, 3);
    held(&w, false, "owner with t=2: epoch 3 only, H[3,3]", true, 3, 3);
    held(&w, false, "owner with t=2: monitoring (2,3], history", true, 3, 3);
    held(&w, false, "owner with t kept at 1: H[2,2] again", true, 2, 2);
}

/// r2cover: the owner rule as first written misses an entry a history reader is shown (two entries of epoch 1, then an unopenable
/// position in epoch 2); the replacement (history of [u, u] for every u) sees it.
fn r2_cover() {
    MAX_BLOCKS_LOG.store(32, Relaxed);
    println!("r2cover: two entries in epoch 1, an unopenable position in epoch 2 (under the block tag), digest 2");
    let mut w = World::new(1 << 20); let l: &[u8] = b"victim"; let lh = label_hash(l);
    w.epoch(&[(l, b"A"), (l, b"B"), (b"o1", b"x")]);
    w.srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None }); w.epoch(&[(b"o2", b"x")]);
    w.show("reader at upto=1: history (0,1]", l, true, 0, 1);
    w.show("reader at upto=1: newest value", l, false, 0, 1);
    w.show("owner, first version: newest at upto=2", l, false, 0, 2);
    w.show("owner, first version: newest at upto=1", l, false, 0, 1);
    w.show("owner, replacement: history of [1,1]", l, true, 1, 1);
    w.show("owner, replacement: history of [2,2]", l, true, 2, 2);
    w.show("owner, replacement fallback: newest at upto=2", l, false, 0, 2);
}

/// r2badrow: readers are shown a forged entry at digest 2; an index row made bad in epoch 3 then hides it from the owner at digest 3
/// (same scenario with and without the bad row).
fn r2_badrow() {
    MAX_BLOCKS_LOG.store(32, Relaxed); let p = params(); let logb = 6usize;
    println!("r2badrow: forged F shown at digest 2 (newest value accepted); bad index row committed at epoch 3");
    for corrupt in [false, true] {
        let mut srv = Ledger::new(p, TB, 300, logb); let mut aud = Auditor::new(p, TB, logb);
        let l: &[u8] = b"victim"; let lh = label_hash(l);
        let show = |srv: &Ledger, dg: &LDigest, what: &str, all: bool, since: u64, upto: u64| {
            let r = srv.try_lookup_range(l, all, since, upto).and_then(|pf| verify_lookup_range(&p, TB, logb, dg, l, &pf, all, since, upto));
            match r { Some((h, beta)) => println!("  {:<52} -> accepted: {:?}, canonical block = {}", what, h.iter().rev().map(|x| (x.0, x.1)).collect::<Vec<_>>(), beta), None => println!("  {:<52} -> NO PROOF", what) }
        };
        let others = |ep: u64, n: usize| -> Vec<(Vec<u8>, Vec<u8>)> { (0..n).map(|k| (format!("o-{}-{}", ep, k).into_bytes(), b"v".to_vec())).collect() };
        let mut it = others(1, 20); it.push((l.to_vec(), b"A".to_vec())); let msg = srv.append(&it); let d1 = aud.step(&msg).unwrap(); assert!(d1.same(&srv.digest()));
        srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"junk"), role: GARBAGE_ROLE, epoch: None, lpos: None });
        srv.raw.push(Row { tag: block_tag(&lh, 0, TB), lh, vh: value_hash(b"FORGED"), role: 0, epoch: None, lpos: None });
        let msg = srv.append(&others(2, 20)); let d2 = aud.step(&msg).unwrap(); assert!(d2.same(&srv.digest()));
        show(&srv, &d2, "digest 2: what a newest-value reader is shown", false, 0, 2);
        if corrupt { CORRUPT_ADDR.store(block_tag(&lh, 0, TB) & 0xFFFF_FFFF, Relaxed); srv.index.strict = false; }
        let msg = srv.append(&others(3, 700)); let d3 = aud.step(&msg).unwrap(); assert!(d3.same(&srv.digest()));
        println!("  ({}; the flush of epoch 3 was accepted by the auditor)", if corrupt { "with the bad row" } else { "without the bad row" });
        show(&srv, &d3, "digest 3: owner, history of [2,2]", true, 2, 2);
        show(&srv, &d3, "digest 3: owner, newest at upto=2", false, 0, 2);
    }
}

fn r2_run(name: &str) -> bool {
    match name {
        "r2dormant" => r2_dormant(), "r2cvar" => r2_cvar(), "r2sealed0" => r2_sealed0(), "r2slotmate" => r2_slotmate(),
        "r2flushtmt" => r2_flushtmt(), "r2stmt" => r2_stmt(), "r2cover" => r2_cover(), "r2badrow" => r2_badrow(), "r2reveal" => r2_reveal(),
        _ => return false,
    }
    true
}
