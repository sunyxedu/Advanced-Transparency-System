//! The fold-path dictionary: aligned LSM levels, one FRI chain over all levels, exact reads by fold path.
use crate::fri::{self, Chain, Opening, Params};
use crate::gf::{self, E};
use crate::merge::{self, MergeProof, TabPub};
use crate::merkle::{self, Transcript, H};
use crate::table::{label_id, limbs, pay, pin_comb, pin_point, pins_on, tower, Entry, Kind, Table};
use std::sync::Arc;

pub const EMPTY: H = [0xEEu8; 32];
/// Chain-audit policy.  A suffix audit re-tests only the recomputed layers of the lookup chain.  Without layer pins that is sound only
/// while every layer has a unique close codeword, i.e. when q reaches the unique-decoding bound for the target security level; below
/// it every digest's chain must be audited by full fold paths.  With layer pins (`fri::layer_pins_on`) the reused layers are tied to
/// one codeword by their published out-of-domain values, and suffix audits are allowed at any q.  `FULL_AUDITS` forces full audits
/// everywhere; `TOY` lets the built-in tests, which use tiny query counts, exercise suffix audits without layer pins.
pub const SEC_BITS: f64 = 100.0;
pub static FULL_AUDITS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub static TOY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn suffix_allowed(p: &Params) -> bool {
    if FULL_AUDITS.load(std::sync::atomic::Ordering::Relaxed) { return false; }
    if TOY.load(std::sync::atomic::Ordering::Relaxed) || fri::layer_pins_on() { return true; }
    let per_query = -((1.0 + 0.5f64.powi(p.rho as i32)) / 2.0).log2();      // unique decoding: a query catches a word at the radius with probability (1 - rate) / 2
    p.q as f64 * per_query >= SEC_BITS
}
/// `pins[i]`: the out-of-domain pin of the level-i table (see `table::pin_point`).
/// `lpins[i]`: the layer pin of chain layer i, the value of its polynomial at a point drawn after its root (see `fri`); `lpins[0]` is
/// unused and zero.  Empty when layer pins are off.
#[derive(Clone)]
pub struct Digest { pub epoch: u64, pub roots: Vec<Option<H>>, pub pins: Vec<Option<E>>, pub groots: Vec<H>, pub lpins: Vec<E>, pub fin: Vec<E> }
#[derive(Clone, PartialEq)]
pub struct Path { pub ops: Vec<Opening>, pub rows: Vec<Option<(Vec<u64>, Vec<H>)>> }
pub struct Audit { pub start: usize, pub full: bool, pub paths: Vec<Path>, pub multi_bytes: usize }
/// `batch_pin`: the out-of-domain pin of the batch table (zero in a flush, which has no batch table)
pub struct Transition { pub target: usize, pub batch_logn: usize, pub batch_root: H, pub batch_pin: E, pub merge: MergeProof, pub audit: Audit }
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Hit { pub vh: [u64; 4], pub epoch: u64, pub seq: u64, pub level: usize }
#[derive(Clone)]
pub struct Dict { pub p: Params, pub levels: Vec<Option<Arc<Table>>>, pub chain: Option<Chain>, pub epoch: u64, pub seq: u64,
                  /// attack hook: corrupt this label's stored value in the committed word of the next merge output
                  pub attack: Option<Vec<u8>>, pub attack_kind: usize, pub strict: bool, pub incremental: bool,
                  /// ablation: no levels, every epoch rewrites one table that holds everything
                  pub flat: bool,
                  /// attack strategy: also make every fold layer consistent with the corrupted row
                  pub adaptive: bool,
                  /// ambiguity attack: (victim label, seed). The next merge output holding the victim is committed as a word that agrees
                  /// with the honest codeword A on one half of the non-systematic positions and with B (victim removed) elsewhere.
                  pub amb: Option<(Vec<u8>, u64)>,
                  /// grinding knobs of the attacker: garbage added at an unopened position of an auxiliary word / of one chain layer
                  pub merge_nonce: u64, pub chain_tweak: Option<(usize, u64)>,
                  /// attack hook for `flush`: the entry list the prover pretends the verifier holds
                  pub ext_override: Option<Vec<Entry>>,
                  /// attack hooks on pins: publish the pin of the other codeword in the ambiguity attack / publish a wrong pin for the top output table
                  pub amb_pin_b: bool, pub bad_pin: bool,
                  /// attack on suffix audits below the unique-decoding bound (see `ChainAmb`)
                  pub chain_amb: Option<ChainAmb>,
                  /// entries that the last `flush` could not place (see `flush`)
                  pub left: Vec<Entry>,
                  /// test hooks (from the independent review): place cells in the opposite order; keep an all-empty level-0 table
                  pub rev_place: bool, pub keep_empty: bool,
                  /// attack hook: give one column of the highest rewritten table degree n (`Table::degree_shift`)
                  pub shift_deg: bool }
/// Attack on suffix audits (two transcripts, one ambiguous chain layer).  Stage 1, in the epoch that rewrites `level`: the row of the
/// victim in the level table is committed with its occupancy flag cleared, and chain layer `level` is committed as a mixed word:
/// the honest values g on about half of the non-systematic cosets, g* = g + delta on the others and on every systematic coset, where
/// delta = c (X^n - 1) / (X - x_victim) has degree < n, vanishes at every other slot point and equals, at the victim's point, the
/// difference that the corrupted row makes.  The layers below follow g.  Stage 2, in a later epoch that rewrites only levels below
/// `level`: the new lower layers are built from Fold(g*).  A suffix audit then tests only cosets of the old mixed layer against the new
/// lower layers, and the victim's fold path is consistent on both sides.
#[derive(Clone)]
pub struct ChainAmb { pub level: usize, pub seed: u64, pub star_fold: Option<Vec<E>>,
                      /// with layer pins: the prover continues with g* in stage 1 (publishes g*'s layer pin and builds the layers below from it)
                      pub follow_star: bool }

impl Digest {
    pub fn top(&self) -> Option<usize> { (0..self.roots.len()).rev().find(|i| self.roots[*i].is_some()) }
    pub fn bytes(&self) -> usize { 8 + 33 * self.roots.len() + 8 * crate::gf::DEG * self.pins.iter().flatten().count() + 32 * self.groots.len() + 8 * crate::gf::DEG * (self.fin.len() + self.lpins.len().saturating_sub(1)) }
}
impl Path {
    pub fn bytes(&self) -> usize {
        let mut s = 0; for (c, p) in &self.ops { s += 8 * crate::gf::DEG * c.len() + 32 * p.len(); }
        for r in self.rows.iter().flatten() { s += 8 * r.0.len() + 32 * r.1.len(); } s
    }
    pub fn hashes(&self) -> usize { self.ops.iter().map(|o| o.1.len()).sum::<usize>() + self.rows.iter().flatten().map(|r| r.1.len()).sum::<usize>() }
}
impl Audit { pub fn bytes(&self) -> usize { self.paths.iter().map(|p| p.bytes()).sum() } }
/// target, batch size, batch root and pin, the two fields of the audit (start layer, kind), the merge proof, the audit paths
impl Transition { pub fn bytes(&self) -> usize { 48 + 8 * crate::gf::DEG + 9 + self.merge.bytes() + self.audit.bytes() } }

fn inject(xi: E, row: &[u64]) -> E { let mut acc = E::ZERO; let mut pw = xi; for v in row { acc = acc.add(pw.mulb(*v)); pw = pw.mul(xi); } acc }
/// Ablation switch: with it set, a transition draws the query positions of its merge proof and of its chain audit independently and
/// the audit carries every row itself (the protocol before positions were shared; the single-epoch ambiguity attack is run against it).
pub static SHARED_OFF: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// A transition's merge proof and chain audit use the same query positions: the final transcript state of the new lookup chain is
/// absorbed by the merge proof before the positions are drawn, and the audit takes the rows of the rewritten levels from the proof.
pub fn shared_on() -> bool { !SHARED_OFF.load(std::sync::atomic::Ordering::Relaxed) }
/// what the chain transcript absorbs for a level: the table root together with its pin
fn level_bind(root: Option<&H>, pin: Option<E>) -> H {
    match (root, pin) {
        (None, _) => EMPTY,
        (Some(r), Some(v)) if pins_on() => { let mut row = Vec::with_capacity(4 + gf::DEG); for k in 0..4 { let mut b = [0u8; 8]; b.copy_from_slice(&r[8 * k..8 * k + 8]); row.push(u64::from_le_bytes(b)); } row.extend(v.0); merkle::hash_row(&row) }
        (Some(r), _) => *r,
    }
}
/// Contribution of the level-i table to the lookup chain at the domain point with index ix: the xi-combination of the row and, with
/// the next power of xi, the pin quotient (sum_k kappa^k row_k - pin) / (x - z0).
fn level_contrib(p: &Params, i: usize, ix: usize, xi: E, root: &H, pin: Option<E>, row: &[u64]) -> Option<E> {
    let raw = inject(xi, row); if !pins_on() { return Some(raw); }
    let (z0, kappa) = pin_point(root); let x = E::b(gf::pow(gf::root(p.dlog(i)), ix as u64));
    let den = x.sub(z0); if den.is_zero() { return None; }                                              // the pin point lies in the domain (probability about |D| / |K|): reject, as the merge argument does
    Some(raw.add(xi.pow(row.len() as u64 + 1).mul(pin_comb(kappa, row).sub(pin?)).mul(den.inv())))
}
/// Structural checks on a digest, then the chain transcript.  Lengths are checked before any work that depends on them.  `groots[0]`
/// has no meaning (layer 0 is sent as `fin`); it must be all zero so that a digest has exactly one encoding.
pub struct Replay { pub top: usize, pub alphas: Vec<E>, pub xis: Vec<E>, pub zs: Vec<E>, pub end: Transcript }
/// The transcript of a lookup chain.  It starts by absorbing the index of the top level: every later state then determines which
/// level its round belongs to, and with it the format (tree depth, row width, degree) of the table and of the chain layer absorbed in
/// that round.  (Without it two digests with different top levels could share a prefix of challenges; found by the third pass of the
/// proof review.)  A chain whose upper layers are reused has the same top level, so the reused prefix is unchanged.
fn chain_transcript(top: usize) -> Transcript {
    let mut tr = Transcript::new(if fri::layer_pins_on() { &b"chain/lp"[..] } else { &b"chain"[..] }); tr.absorb(&(top as u64).to_le_bytes()); tr
}
/// The statement of a proof: which kind of proof it is and the digests it relates, field by field.  It is absorbed before the query
/// positions of the proof are drawn (as `bind` of the multiset argument; a stand-alone full audit absorbs it into the chain
/// transcript), so that a proof is accepted for one pair of digests only.  The checks themselves read only part of what they are
/// given: a transition reads the tables of the older digest up to the target and its reused levels and layers, a flush has no batch
/// table that would carry the epoch, a skip proof reads no chain field, a full audit does not read the epoch.  Without the statement
/// those fields could be changed under an accepted proof (found by the code review after layout v5; no forgery followed from it,
/// since an auditor passes its own previous digest).  One absorb per field: no hash input holds more than two hash values.
pub const ST_TRANSITION: u8 = 1; pub const ST_FLUSH: u8 = 2; pub const ST_SPAN: u8 = 3; pub const ST_FULL: u8 = 4;
fn absorb_digest(tr: &mut Transcript, d: &Digest) {
    tr.absorb(&d.epoch.to_le_bytes());
    tr.absorb(&(d.roots.len() as u64).to_le_bytes()); for i in 0..d.roots.len() { tr.absorb(&level_bind(d.roots[i].as_ref(), d.pins.get(i).copied().flatten())); }
    tr.absorb(&(d.groots.len() as u64).to_le_bytes()); for r in &d.groots { tr.absorb(r); }
    tr.absorb(&(d.lpins.len() as u64).to_le_bytes()); tr.absorb_e(&d.lpins);
    tr.absorb(&(d.fin.len() as u64).to_le_bytes()); tr.absorb_e(&d.fin);
}
/// `chain_end`: the final transcript state of the newer digest's lookup chain (transitions and flushes, whose chain audit uses the
/// query positions of the multiset argument).
pub fn statement(kind: u8, old: Option<&Digest>, new: &Digest, chain_end: Option<&H>) -> H {
    let mut tr = Transcript::new(b"statement"); tr.absorb(&[kind, old.is_some() as u8, chain_end.is_some() as u8]);
    if let Some(d) = old { absorb_digest(&mut tr, d); }
    absorb_digest(&mut tr, new);
    if let Some(e) = chain_end { tr.absorb(e); }
    tr.st
}
/// Structure of a digest (lengths before any work that depends on them, canonical field elements, one encoding of the unused fields):
/// the index of its top level, or None.  Every verifier checks it for every digest it is given, also for the old digest of a
/// transition and for both ends of a skip proof, which the caller normally holds as already accepted.
pub fn well_formed(p: &Params, d: &Digest) -> Option<usize> {
    if !p.ok() || d.roots.len() != p.g || d.pins.len() != p.g || d.epoch >= gf::P { return None; }                  // epoch stamps are field elements: no epoch at or above p
    let top = d.top()?; if d.groots.len() != top + 1 || d.fin.len() != (1 << p.j(0)) || d.groots[0] != [0u8; 32] || !crate::gf::canon_e(&d.fin) { return None; }
    if pins_on() && (0..d.roots.len()).any(|i| d.pins[i].is_some() != d.roots[i].is_some() || !d.pins[i].map(|v| gf::canon_e(&[v])).unwrap_or(true)) { return None; }
    if fri::layer_pins_on() { if d.lpins.len() != top + 1 || !d.lpins[0].is_zero() || !gf::canon_e(&d.lpins) { return None; } } else if !d.lpins.is_empty() { return None; }
    Some(top)
}
fn replay(p: &Params, d: &Digest) -> Option<Replay> {
    let top = well_formed(p, d)?; let lp = fri::layer_pins_on();
    let (alphas, xis, zs, end) = fri::replay(top, chain_transcript(top), &|i| level_bind(d.roots[i].as_ref(), d.pins[i]), &d.groots, &d.fin, if lp { Some(&d.lpins[..]) } else { None });
    Some(Replay { top, alphas, xis, zs, end })
}
/// The first-round challenges (xi, z, alpha) of a digest's lookup chain, for tests of what the chain transcript binds.
pub fn chain_challenges(p: &Params, d: &Digest) -> Option<(E, E, E)> { let rp = replay(p, d)?; Some((rp.xis[rp.top], rp.zs[rp.top], rp.alphas[rp.top])) }
/// verify one fold path against a digest; returns the opened rows by level
/// `given` = (rows by level, u): rows that the merge proof of the same transition opened and authenticated at the positions u mod |D_i|
/// (the rows of the rewritten levels).  The path must pass through exactly those positions and must not repeat the rows.
fn check_path(p: &Params, d: &Digest, rp: &Replay, start: usize, idx: usize, full: bool, path: &Path, given: Option<(&[Option<Vec<u64>>], u64)>) -> Option<Vec<Option<Vec<u64>>>> {
    let (top, alphas, xis) = (rp.top, &rp.alphas[..], &rp.xis[..]);
    if path.rows.len() != start + 1 { return None; }
    if !full && path.rows[0].is_some() { return None; }                                                 // a suffix audit does not read the row of its first layer: nothing unused in a proof
    let mut got: Vec<Option<Vec<u64>>> = vec![None; top + 1];
    let mut contrib = |i: usize, ix: usize| -> Option<E> {
        match (&d.roots[i], &path.rows[start - i], given.and_then(|g| g.0.get(i)).and_then(|r| r.as_ref())) {
            (None, None, None) => Some(E::ZERO),
            (Some(root), None, Some(row)) => {
                if row.len() != Kind::Level(i).cw(p) * p.b || ix != (given.unwrap().1 as usize) & ((1usize << p.dlog(i)) - 1) { return None; }
                got[i] = Some(row.clone()); level_contrib(p, i, ix, xis[i], root, d.pins[i], row)
            }
            (Some(root), Some((row, pth)), None) => {
                if row.len() != Kind::Level(i).cw(p) * p.b || !crate::gf::canon(row) || !merkle::verify(root, ix, merkle::hash_row(row), pth, p.dlog(i)) { return None; }
                got[i] = Some(row.clone()); level_contrib(p, i, ix, xis[i], root, d.pins[i], row)
            }
            _ => None,
        }
    };
    let lp = if fri::layer_pins_on() { Some((&rp.zs[..], &d.lpins[..])) } else { None };
    if fri::verify_path(p, start, idx, full, &d.groots, alphas, &d.fin, &path.ops, lp, &mut contrib) { Some(got) } else { None }
}
pub fn verify_lookup(p: &Params, d: &Digest, label: &[u8], path: &Path) -> Option<Vec<Hit>> {
    let rp = replay(p, d)?; let top = rp.top; let (lh, addr) = label_id(label);
    let idx = ((addr as usize) & ((1 << p.j(top)) - 1)) << p.rho;
    let rows = check_path(p, d, &rp, top, idx, true, path, None)?;
    let mut hits = Vec::new();
    for i in 0..=top {
        let row = match &rows[i] { Some(r) => r, None => continue };
        let cw = Kind::Level(i).cw(p); let nt = p.g - 1 - i;
        for c in 0..p.b {
            let cell = &row[c * cw..(c + 1) * cw];
            let l = limbs();
            if cell[0] != 1 || cell[1 + nt..1 + nt + l] != lh[..l] { continue; }
            if (0..nt).any(|k| cell[1 + k] != tower(p, addr, i + 1 + k)) { continue; }
            let mut vh = [0u64; 4]; vh[..l].copy_from_slice(&cell[1 + nt + l..1 + nt + 2 * l]);
            hits.push(Hit { vh, epoch: cell[1 + nt + 2 * l], seq: cell[1 + nt + pay() - 1], level: i });
        }
    }
    if hits.iter().any(|h| h.epoch == 0 || h.epoch > d.epoch) { return None; }   // an entry cannot be stamped after the digest it is read from
    // A total order on the cell contents: `seq` is chosen by the server and need not be unique, and the position of a cell (level,
    // index in the slot) changes at merges.  With this key the answer, including its order, is a function of the set of cells.
    hits.sort_by_key(|h| (h.epoch, h.seq, h.vh, h.level)); Some(hits)
}
/// Both digests of a transition are well formed (the old digest is one that an auditor accepted earlier, but nothing here relies on
/// that).
fn shape_ok(p: &Params, old: Option<&Digest>, new: &Digest) -> bool { well_formed(p, new).is_some() && old.map(|d| well_formed(p, d).is_some()).unwrap_or(true) }
/// One encoding per transition: the target is the highest level whose (root, pin) differs between the two digests, or 0 if none
/// differs at or below it.  (The levels above the target are compared by the callers.)
fn target_ok(old: Option<&Digest>, new: &Digest, target: usize) -> bool {
    target == 0 || old.and_then(|d| d.roots[target]) != new.roots[target] || old.and_then(|d| d.pins[target]) != new.pins[target]
}
/// (merge proof accepted, chain audit accepted); a structurally invalid transition gives (false, false)
pub fn verify_parts(p: &Params, old: Option<&Digest>, new: &Digest, t: &Transition) -> (bool, bool) {
    if !p.ok() || !shape_ok(p, old, new) { return (false, false); }                                    // (well formed: epochs below p, so the next line cannot overflow)
    let oe = old.map(|d| d.epoch).unwrap_or(0); if new.epoch != oe + 1 || t.target >= p.g { return (false, false); }
    if !target_ok(old, new, t.target) { return (false, false); }
    if t.batch_logn < p.j0 || (t.batch_logn - p.j0) % p.a != 0 || t.batch_logn > p.j(p.g - 1) { return (false, false); }
    let mut pubs = vec![TabPub { kind: Kind::Batch(new.epoch), logn: t.batch_logn, root: t.batch_root, is_out: false, pin: Some(t.batch_pin) }];
    if new.pins.len() != p.g || old.map(|d| d.pins.len() != p.g).unwrap_or(false) { return (false, false); }
    for i in 0..p.g {
        let o = old.and_then(|d| d.roots[i]); let op = old.and_then(|d| d.pins[i]);
        if i > t.target { if o != new.roots[i] || op != new.pins[i] { return (false, false); } continue; }
        if let Some(r) = o { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: false, pin: op }); }
        if let Some(r) = new.roots[i] { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: true, pin: new.pins[i] }); }
    }
    let rp = match replay(p, new) { Some(x) => x, None => return (false, false) };
    let st = statement(ST_TRANSITION, old, new, Some(&rp.end.st));
    let (merge_ok, sh) = merge::verify_shared(p, &pubs, 0, &t.merge, None, None, if shared_on() { Some(&st) } else { None });
    (merge_ok, verify_chain_audit(p, old, new, t, &rp, sh.as_ref()))
}
/// `sh`: what the merge proof of the same transition shares with the audit (query draws, rows of the rewritten levels); without it
/// the audit of a transition cannot be checked when positions are shared.
fn verify_chain_audit(p: &Params, old: Option<&Digest>, new: &Digest, t: &Transition, rp: &Replay, sh: Option<&merge::Shared>) -> bool {
    let top = rp.top; let mut end = rp.end.clone(); let shared = shared_on(); if shared && sh.is_none() { return false; }
    // one encoding: a full audit starts at the top layer, a suffix audit at the layer just above the target
    let a = &t.audit; if a.paths.len() != p.q || a.start > top || (a.full && a.start != top) || (!a.full && a.start != t.target + 1) { return false; }
    if !a.full && !suffix_allowed(p) { return false; }
    if !a.full { // layers that are not re-tested must be the already audited ones, with the same published layer pins
        let od = match old { Some(d) => d, None => return false };
        if od.top() != Some(top) || (a.start..=top).any(|i| od.groots[i] != new.groots[i]) { return false; }
        if fri::layer_pins_on() && (od.lpins.len() != top + 1 || (a.start..=top).any(|i| od.lpins[i] != new.lpins[i])) { return false; }
    }
    let dom = if a.full { 1usize << p.dlog(top) } else { p.m(a.start) };
    for (k, path) in a.paths.iter().enumerate() {
        let (idx, given) = match sh { Some(s) if shared => ((s.us[k] as usize) & (dom - 1), Some((&s.rows[k][..], s.us[k]))), _ => (end.index(dom), None) };
        if check_path(p, new, rp, a.start, idx, a.full, path, given).is_none() { return false; }
    }
    true
}
pub fn verify_transition(p: &Params, old: Option<&Digest>, new: &Digest, t: &Transition) -> bool { let (m, c) = verify_parts(p, old, new, t); m && c }
/// Transition produced by `Dict::flush`: the inserted entries `ext` are known to the verifier, which computes their side of the
/// multiset equality itself.  Everything else (unchanged upper levels, chain audit) is as in `verify_transition`.
pub fn verify_flush(p: &Params, old: Option<&Digest>, new: &Digest, ext: &[Entry], t: &Transition) -> bool {
    if !p.ok() || !shape_ok(p, old, new) { return false; }
    let oe = old.map(|d| d.epoch).unwrap_or(0); if new.epoch != oe + 1 || t.target >= p.g || ext.is_empty() { return false; }
    if t.batch_logn != 0 || t.batch_root != [0u8; 32] || !t.batch_pin.is_zero() { return false; }       // there is no batch table in a flush
    if !target_ok(old, new, t.target) { return false; }
    let mut pubs = Vec::new(); if new.pins.len() != p.g || old.map(|d| d.pins.len() != p.g).unwrap_or(false) { return false; }
    for i in 0..p.g {
        let o = old.and_then(|d| d.roots[i]); let op = old.and_then(|d| d.pins[i]);
        if i > t.target { if o != new.roots[i] || op != new.pins[i] { return false; } continue; }
        if let Some(r) = o { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: false, pin: op }); }
        if let Some(r) = new.roots[i] { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: true, pin: new.pins[i] }); }
    }
    if pubs.is_empty() { return false; }
    let rp = match replay(p, new) { Some(x) => x, None => return false };
    let st = statement(ST_FLUSH, old, new, Some(&rp.end.st));
    let (merge_ok, sh) = merge::verify_shared(p, &pubs, 0, &t.merge, None, Some(ext), if shared_on() { Some(&st) } else { None });
    merge_ok && verify_chain_audit(p, old, new, t, &rp, sh.as_ref())
}
/// Exact read of the fold path of `addr`: every occupied cell in the slots of `addr` whose stored address components agree with it,
/// as (level, payload columns).  None if the proof is rejected.
pub fn verify_cells(p: &Params, d: &Digest, addr: u32, path: &Path) -> Option<Vec<(usize, Vec<u64>)>> {
    let rp = replay(p, d)?; let top = rp.top;
    let idx = ((addr as usize) & ((1 << p.j(top)) - 1)) << p.rho;
    let rows = check_path(p, d, &rp, top, idx, true, path, None)?;
    let mut out = Vec::new();
    for i in 0..=top {
        let row = match &rows[i] { Some(r) => r, None => continue };
        let cw = Kind::Level(i).cw(p); let nt = p.g - 1 - i;
        for c in 0..p.b {
            let cell = &row[c * cw..(c + 1) * cw];
            if cell[0] != 1 || (0..nt).any(|k| cell[1 + k] != tower(p, addr, i + 1 + k)) { continue; }
            out.push((i, cell[1 + nt..].to_vec()));
        }
    }
    Some(out)
}

/// Skip proof between an earlier digest (epoch s) and a later one (epoch s + 2^K): levels above `t` have the same roots; every occupied
/// cell of the earlier tables at levels <= t occurs among the occupied cells of the later tables at levels <= t; and every other occupied
/// cell of the later tables carries an epoch stamp in (s, s + 2^K].  It carries no statement about the digests in between.
pub struct Span { pub t: usize, pub proof: Option<MergeProof> }
impl Span {
    pub fn bytes(&self) -> usize { 8 + self.proof.as_ref().map(|p| p.bytes()).unwrap_or(0) }
    pub fn multi_bytes(&self) -> usize { 8 + self.proof.as_ref().map(|p| p.multi_bytes).unwrap_or(0) }
    pub fn tables(&self) -> usize { self.proof.as_ref().map(|p| p.tabs.len()).unwrap_or(0) }
}
pub fn verify_span(p: &Params, old: &Digest, new: &Digest, sp: &Span) -> bool {
    if well_formed(p, old).is_none() || well_formed(p, new).is_none() || new.epoch <= old.epoch || sp.t >= p.g { return false; }   // (well formed: epochs below p, so s + 2^K < p and the range constraint on epoch stamps cannot wrap)   // s + 2^K < p: the range constraint on epoch stamps cannot wrap
    let len = new.epoch - old.epoch; if !len.is_power_of_two() || old.epoch % len != 0 { return false; } let kk = len.trailing_zeros() as usize;   // aligned dyadic intervals only (the meeting lemma needs it)
    if old.pins.len() != p.g || new.pins.len() != p.g || (sp.t + 1..p.g).any(|i| old.roots[i] != new.roots[i] || old.pins[i] != new.pins[i]) { return false; }
    if sp.t > 0 && old.roots[sp.t] == new.roots[sp.t] && old.pins[sp.t] == new.pins[sp.t] { return false; }       // one encoding: t is the highest level that differs
    let mut pubs = Vec::new();
    for i in 0..=sp.t { if let Some(r) = old.roots[i] { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: false, pin: old.pins[i] }); } }
    let nin = pubs.len();
    for i in 0..=sp.t { if let Some(r) = new.roots[i] { pubs.push(TabPub { kind: Kind::Level(i), logn: p.j(i), root: r, is_out: true, pin: new.pins[i] }); } }
    if pubs.len() == nin { return nin == 0 && sp.proof.is_none(); }      // nothing at or below t in the later digest
    let st = statement(ST_SPAN, Some(old), new, None);
    match &sp.proof { None => false, Some(pf) => merge::verify_shared(p, &pubs, 0, pf, Some((old.epoch, kk)), None, if shared_on() { Some(&st) } else { None }).0 }
}
/// q full fold paths on the lookup chain of one digest (what a party that skipped epochs checks before reading from it)
pub fn verify_full_audit(p: &Params, d: &Digest, a: &Audit) -> bool {
    let rp = match replay(p, d) { Some(x) => x, None => return false }; let top = rp.top; let mut end = rp.end.clone();
    if a.paths.len() != p.q || !a.full || a.start != top { return false; }
    if shared_on() { end.absorb(&statement(ST_FULL, None, d, None)); }                                   // the positions depend on every field of the digest, the epoch included
    for path in &a.paths { let idx = end.index(1 << p.dlog(top)); if check_path(p, d, &rp, top, idx, true, path, None).is_none() { return false; } }
    true
}

impl Dict {
    pub fn new(p: Params) -> Dict { assert!(p.ok(), "parameters out of range (see fri::Params::ok)"); let levels = (0..p.g).map(|_| None).collect(); Dict { p, levels, chain: None, epoch: 0, seq: 0, attack: None, attack_kind: 0, strict: true, incremental: true, flat: false, adaptive: false, amb: None, merge_nonce: 0, chain_tweak: None, ext_override: None, amb_pin_b: false, bad_pin: false, chain_amb: None, left: Vec::new(), rev_place: false, keep_empty: false, shift_deg: false } }
    pub fn cap(&self, i: usize) -> usize { (self.p.b << self.p.j(i)) / 4 }
    /// the level tables and counters only (tables are shared, the lookup chain is not copied): what a later span proof needs from an earlier state
    pub fn snapshot(&self) -> Dict { let mut s = Dict::new(self.p); s.levels = self.levels.clone(); s.epoch = self.epoch; s.seq = self.seq; s }
    pub fn count(&self) -> usize { self.levels.iter().flatten().map(|t| t.count()).sum() }
    pub fn top(&self) -> Option<usize> { (0..self.p.g).rev().find(|i| self.levels[*i].is_some()) }
    pub fn digest(&self) -> Digest {
        let c = self.chain.as_ref().unwrap();
        let mut groots = c.roots(); groots.truncate(c.top + 1);
        let lpins = if fri::layer_pins_on() { c.ys[..=c.top].to_vec() } else { Vec::new() };
        Digest { epoch: self.epoch, roots: self.levels.iter().map(|l| l.as_ref().map(|t| t.root())).collect(), pins: self.levels.iter().map(|l| l.as_ref().map(|t| t.pin)).collect(), groots, lpins, fin: c.fin.clone() }
    }
    pub fn rebuild_chain(&mut self, reuse_above: Option<usize>) {
        let top = self.top().expect("empty dictionary"); let old_chain = self.chain.take(); let lv = &self.levels;
        let absorb = |i: usize| level_bind(lv[i].as_ref().map(|t| t.root()).as_ref(), lv[i].as_ref().map(|t| t.pin)); let lp = fri::layer_pins_on();
        let contrib = |i: usize, xi: E| -> Option<Vec<E>> {
            let t = lv[i].as_ref()?; let d = 1usize << self.p.dlog(i); let blk = 1024.min(d);
            let cols = t.chain_lde.as_ref().unwrap_or(&t.lde);
            let mut pw = Vec::with_capacity(cols.len()); let mut cur = xi; for _ in 0..cols.len() { pw.push(cur); cur = cur.mul(xi); }
            let troot = t.root(); let (z0, kappa) = pin_point(&troot); let pinned = pins_on(); let wd = gf::root(self.p.dlog(i));
            let mut kp = Vec::with_capacity(cols.len()); let mut ck = E::ONE; for _ in 0..cols.len() { kp.push(ck); ck = ck.mul(kappa); }
            let parts: Vec<Vec<E>> = crate::par::map(d / blk, |bk| {
                let mut den: Vec<E> = Vec::new();
                if pinned { let mut x = gf::pow(wd, (bk * blk) as u64); for _ in 0..blk { den.push(E::b(x).sub(z0)); x = gf::mul(x, wd); } gf::batch_inv(&mut den); }
                (bk * blk..(bk + 1) * blk).map(|x| {
                    let (mut acc, mut u) = (E::ZERO, E::ZERO);
                    for (k, col) in cols.iter().enumerate() { acc = acc.add(pw[k].mulb(col[x])); if pinned { u = u.add(kp[k].mulb(col[x])); } }
                    if pinned { acc.add(cur.mul(u.sub(t.pin)).mul(den[x - bk * blk])) } else { acc } }).collect() });
            let mut out: Vec<E> = parts.into_iter().flatten().collect();
            if self.adaptive { if let Some((ix, row)) = &t.patch { out[*ix] = level_contrib(&self.p, i, *ix, xi, &troot, Some(t.pin), row).unwrap(); } }
            if let Some((lvl, nonce)) = self.chain_tweak { if lvl == i && nonce != 0 { out[2] = out[2].add(E::b(nonce % crate::gf::P)); } }
            Some(out)
        };
        let mut reuse = match (reuse_above, old_chain) { (Some(t), Some(c)) if c.top == top && t < top => Some((c, t)), _ => None };
        // stage of the suffix-audit attack: 1 if this rebuild recomputes the attacked layer, 2 if it reuses it and a stage-1 result is stored
        let recomputed = |l: usize| reuse.as_ref().map(|(_, t)| l <= *t).unwrap_or(true);
        let stage = match &self.chain_amb { Some(ca) if ca.star_fold.is_none() && ca.level >= 1 && ca.level <= top && recomputed(ca.level) => 1, Some(ca) if ca.star_fold.is_some() && !recomputed(ca.level) && recomputed(ca.level - 1) => 2, _ => 0 };
        if stage == 2 { let ca = self.chain_amb.as_ref().unwrap(); if let Some((c, t)) = reuse.as_mut() { if *t == ca.level - 1 { c.hin[*t] = ca.star_fold.clone(); } } }
        let star: std::cell::RefCell<Option<Vec<E>>> = std::cell::RefCell::new(None);
        let mixer = |i: usize, xi: E, v: &[E]| -> Option<fri::Mixed> {
            let ca = self.chain_amb.as_ref()?; if stage != 1 || i != ca.level { return None; }
            let t = lv[i].as_ref()?; let (ix, bad) = t.patch.as_ref()?; let p = &self.p; let troot = t.root();
            let good: Vec<u64> = t.lde.iter().map(|c| c[*ix]).collect();
            let d = level_contrib(p, i, *ix, xi, &troot, Some(t.pin), bad)?.sub(level_contrib(p, i, *ix, xi, &troot, Some(t.pin), &good)?);
            let dl = p.dlog(i); let n = 1u64 << p.j(i); let w = gf::root(dl); let xv = gf::pow(w, *ix as u64);
            let c = d.mulb(gf::mul(xv, gf::inv(n))); let zeta = gf::pow(w, n);                 // delta(x_victim) = c n / x_victim = d
            let m = p.m(i); let pick = |r: usize| -> bool { if r % (1 << p.rho) == 0 { return true; } let mut z = ca.seed ^ (r as u64).wrapping_mul(0x9E3779B97F4A7C15); z ^= z >> 31; z = z.wrapping_mul(0xBF58476D1CE4E5B9); z ^= z >> 29; z & 1 == 1 };
            let mut gs = v.to_vec(); let mut word = v.to_vec(); let mut x = 1u64;
            for idx in 0..v.len() {
                let delta = if idx == *ix { d } else if idx % (1 << p.rho) == 0 { E::ZERO } else { c.mulb(gf::mul(gf::sub(gf::pow(zeta, (idx % (1 << p.rho)) as u64), 1), gf::inv(gf::sub(x, xv)))) };
                gs[idx] = gs[idx].add(delta); if pick(idx % m) { word[idx] = gs[idx]; }
                x = gf::mul(x, w);
            }
            *star.borrow_mut() = Some(gs.clone()); Some((word, if ca.follow_star { Some(gs) } else { None }))
        };
        let c = fri::commit_from(&self.p, top, chain_transcript(top), &absorb, &contrib, !self.strict, reuse, if stage == 1 { Some(&mixer) } else { None }, lp);
        assert!(c.ok || !self.strict, "chain is not low degree");
        // what the layers below would be if they followed g*: with layer pins, the fold of (g* - y) / (X - z) for the published y
        let folded = star.into_inner().map(|gs| { let l = self.chain_amb.as_ref().unwrap().level; fri::fold_all(&gs, c.alphas[l], self.p.dlog(l), self.p.a, if lp { Some((c.zs[l], c.ys[l])) } else { None }) });
        if let (Some(f), Some(ca)) = (folded, self.chain_amb.as_mut()) { ca.star_fold = Some(f); }
        self.chain = Some(c);
    }
    /// openings of the fold path that starts in layer `start` at index `idx`; rows for every layer on the way
    pub fn open_path(&self, start: usize, idx: usize, first_row: bool) -> Path { self.open_path_from(start, idx, first_row, None) }
    /// `skip`: levels up to this one are left out (their rows travel in the merge proof of the same transition)
    fn open_path_from(&self, start: usize, idx: usize, first_row: bool, skip: Option<usize>) -> Path {
        let c = self.chain.as_ref().unwrap(); let ops = c.open(&self.p, start, idx);
        let mut rows = Vec::new(); let mut ix = idx;
        for i in (0..=start).rev() {
            let want = (i < start || first_row) && skip.map(|t| i > t).unwrap_or(true);
            rows.push(if want { self.levels[i].as_ref().map(|t| (t.row(ix), t.tree.open(ix))) } else { None });
            if i > 0 { ix %= self.p.m(i); }
        }
        Path { ops, rows }
    }
    pub fn lookup_at(&self, addr: u32) -> Path { let top = self.top().unwrap(); self.open_path(top, ((addr as usize) & ((1 << self.p.j(top)) - 1)) << self.p.rho, true) }
    pub fn lookup(&self, label: &[u8]) -> Path {
        let top = self.top().unwrap(); let (_, addr) = label_id(label);
        self.open_path(top, ((addr as usize) & ((1 << self.p.j(top)) - 1)) << self.p.rho, true)
    }
    /// A stand-alone audit.  A full one is what `verify_full_audit` checks: its positions are drawn after the statement (the whole
    /// digest) has been absorbed into the chain transcript.
    pub fn audit(&self, start: usize, full: bool) -> Audit {
        let st = if full && shared_on() { Some(statement(ST_FULL, None, &self.digest(), None)) } else { None }; self.audit_with(start, full, None, st.as_ref())
    }
    /// `sh` = (query draws of the merge proof of the same transition, its target level): the audit uses those positions and leaves out
    /// the rows of the levels up to the target, which the merge proof opens at the same positions.
    pub fn audit_shared(&self, start: usize, full: bool, sh: Option<(&[u64], usize)>) -> Audit { self.audit_with(start, full, sh, None) }
    fn audit_with(&self, start: usize, full: bool, sh: Option<(&[u64], usize)>, st: Option<&H>) -> Audit {
        let c = self.chain.as_ref().unwrap(); let top = c.top; let mut end = c.end.clone(); if let Some(b) = st { end.absorb(b); } let dom = if full { 1usize << self.p.dlog(top) } else { self.p.m(start) };
        let starts: Vec<usize> = match sh { Some((us, _)) => us.iter().map(|u| (*u as usize) & (dom - 1)).collect(), None => (0..self.p.q).map(|_| end.index(dom)).collect() };
        let skip = sh.map(|x| x.1); let has_row = |i: usize| self.levels[i].is_some() && (i < start || full) && skip.map(|t| i > t).unwrap_or(true);
        let paths: Vec<Path> = starts.iter().map(|idx| self.open_path_from(start, *idx, full, skip)).collect();
        let plain: usize = paths.iter().map(|p| p.hashes()).sum(); let mut multi = 0; let mut idx = starts.clone();
        for i in (0..=start).rev() {
            if has_row(i) { multi += merkle::multiproof_siblings(self.p.dlog(i), &idx); }
            if i > 0 { for x in idx.iter_mut() { *x %= self.p.m(i); } multi += merkle::multiproof_siblings(self.p.dlog(i) - self.p.a, &idx); }
        }
        let bytes: usize = paths.iter().map(|p| p.bytes()).sum();
        if std::env::var("FOLDLOG_CHECK_MULTI").is_ok() {
            let mut idx = starts.clone(); let mut sibs_total = 0usize;
            let mut check = |depth: usize, items: Vec<(usize, H, Vec<H>)>| {
                let enc = merkle::compress(depth, &items); let plain: Vec<(usize, H)> = items.iter().map(|x| (x.0, x.1)).collect();
                let dec = merkle::expand(depth, &plain, &enc).expect("multiproof decodes");
                assert!(dec.iter().zip(items.iter()).all(|(a, b)| a == &b.2), "multiproof round trip"); sibs_total += enc.len();
            };
            for i in (0..=start).rev() {
                let lvl = start - i;
                if paths[0].rows[lvl].is_some() { check(self.p.dlog(i), paths.iter().zip(idx.iter()).map(|(pt, ix)| { let r = pt.rows[lvl].as_ref().unwrap(); (*ix, merkle::hash_row(&r.0), r.1.clone()) }).collect()); }
                if i > 0 {
                    for x in idx.iter_mut() { *x %= self.p.m(i); }
                    check(self.p.dlog(i) - self.p.a, paths.iter().zip(idx.iter()).map(|(pt, ix)| { let (c, pth) = &pt.ops[start - i]; (*ix, fri::leaf_hash(c), pth.clone()) }).collect());
                }
            }
            assert_eq!(sibs_total, multi, "multiproof size formula");
            merge::MULTI_CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Audit { start, full, paths, multi_bytes: bytes - 32 * plain + 32 * multi }
    }
    /// Skip proof from the earlier state `old` to this one.  `forge`: attack hook, mark one unmatched new cell as matched.
    /// `ends`: the digests of the two states (the statement of the proof; a snapshot keeps no lookup chain, so they are passed in).
    pub fn span_prove(&self, old: &Dict, ends: (&Digest, &Digest), forge: bool) -> Span {
        let p = self.p; let root = |l: &Option<Arc<Table>>| l.as_ref().map(|t| t.root());
        let mut t = p.g - 1; while t > 0 && root(&old.levels[t]) == root(&self.levels[t]) { t -= 1; }
        let ins: Vec<&Table> = (0..=t).filter_map(|i| old.levels[i].as_deref()).collect();
        let outs: Vec<&Table> = (0..=t).filter_map(|i| self.levels[i].as_deref()).collect();
        if outs.is_empty() { return Span { t, proof: None }; }
        let len = self.epoch - old.epoch; assert!(len.is_power_of_two(), "spans have power-of-two length"); let kk = len.trailing_zeros() as usize;
        let mut pending: std::collections::HashSet<u64> = ins.iter().flat_map(|t| t.slots.iter().flatten().map(|e| e.seq)).collect();
        let mut tabs: Vec<(&Table, bool)> = ins.iter().map(|t| (*t, false)).collect();
        let mut mult: Vec<Option<Vec<u8>>> = ins.iter().map(|_| None).collect(); let mut forged = !forge;
        for t in &outs {
            let mut m = vec![0u8; p.b << t.logn];
            for (sl, slot) in t.slots.iter().enumerate() { for (c, e) in slot.iter().enumerate() {
                if pending.remove(&e.seq) { m[sl * p.b + c] = 1; } else if !forged { m[sl * p.b + c] = 1; forged = true; } } }
            mult.push(Some(m)); tabs.push((t, true));
        }
        let st = statement(ST_SPAN, Some(ends.0), ends.1, None);
        let (pf, ok) = merge::prove(&p, &tabs, 0, !self.strict, 0, Some((&mult[..], old.epoch, kk)), None, if shared_on() { Some(&st) } else { None }); assert!(ok || !self.strict);
        Span { t, proof: Some(pf) }
    }
    /// append one epoch of (label, value) pairs; panics if they cannot be placed (see `try_append`)
    pub fn append(&mut self, items: &[(Vec<u8>, Vec<u8>)], suffix_audit: bool) -> Transition { self.try_append(items, suffix_audit).expect("dictionary full: the batch cannot be placed") }
    /// Append one epoch of (label, value) pairs, or None with the dictionary unchanged if they cannot be placed: the dictionary is
    /// full, or the slots of one address are full at every level (b cells per level; a label with many versions, or labels chosen
    /// to share an address).  The plain dictionary has nowhere to keep such an entry (the ledger keeps it pending), so the server
    /// has to refuse the update.
    pub fn try_append(&mut self, items: &[(Vec<u8>, Vec<u8>)], suffix_audit: bool) -> Option<Transition> {
        let seq0 = self.seq; self.epoch += 1;
        let es: Vec<Entry> = items.iter().map(|(l, v)| { self.seq += 1; Entry::new(l, v, self.epoch, self.seq) }).collect();
        let t = self.try_append_core(es, suffix_audit, false); if t.is_none() { self.epoch -= 1; self.seq = seq0; } t
    }
    /// Insert entries that the verifier holds itself (see `verify_flush`): no batch table is committed for them.
    /// The levels to rewrite are chosen by entry count alone.  Entries whose slots are full at every rewritten level are not inserted;
    /// they are returned and stay with the verifier (so colliding addresses cost a few pending entries, not a rewrite of higher levels).
    /// If none of them can be inserted the dictionary is left unchanged and no transition is returned (a flush inserts at least one entry).
    pub fn flush(&mut self, es: Vec<Entry>, suffix_audit: bool) -> (Option<Transition>, Vec<Entry>) {
        self.epoch += 1; self.left.clear(); let t = self.try_append_core(es, suffix_audit, true); if t.is_none() { self.epoch -= 1; } (t, std::mem::take(&mut self.left))
    }
    pub fn append_core(&mut self, es: Vec<Entry>, suffix_audit: bool, external: bool) -> Transition { self.try_append_core(es, suffix_audit, external).expect("dictionary full: the batch cannot be placed") }
    fn try_append_core(&mut self, es: Vec<Entry>, suffix_audit: bool, external: bool) -> Option<Transition> {
        let p = self.p; let mut tm = std::time::Instant::now();
        // the digest the verifier holds before this step (none before the first one); both callers have already advanced the epoch
        let old_dg = if self.top().is_none() { None } else { if self.chain.is_none() { self.rebuild_chain(None); } let mut d = self.digest(); d.epoch = self.epoch - 1; Some(d) };
        if !external && es.len() > self.cap(p.g - 1) { return None; }                                  // more entries than the top level holds: refuse before any table is built (nothing has been changed)
        let mut target = 0; let mut acc = es.len();
        loop { acc += self.levels[target].as_ref().map(|t| t.count()).unwrap_or(0); if acc <= self.cap(target) { break; } target += 1; if target >= p.g { return None; } }                  // more entries than the levels hold; nothing has been changed
        if self.flat { target = p.g - 1; }
        // A batch that cannot be placed is refused before any table is built (the batch table included) and before any level is
        // rebuilt a second time: the placement is first simulated level by level, climbing one level at a time until every entry fits.
        if !external {
            let mut tt = target;
            loop {
                let mut rest: Vec<Entry> = es.clone();
                for i in 0..=tt { if let Some(t) = &self.levels[i] { for s in &t.slots { rest.extend(s.iter().cloned()); } } }
                if self.rev_place { rest.reverse(); }
                // counting only: per level a map from slot to occupancy; no slot vector of the level's size and no table is allocated
                for i in (0..=tt).rev() {
                    if rest.is_empty() { break; }
                    let mask = (1usize << p.j(i)) - 1; let mut cnt: std::collections::HashMap<usize, usize> = std::collections::HashMap::new(); let mut left = Vec::new();
                    for e in rest { let c = cnt.entry((e.addr as usize) & mask).or_insert(0); if *c < p.b { *c += 1; } else { left.push(e); } }
                    rest = left;
                }
                if rest.is_empty() { target = tt; break; }
                tt += 1; if tt >= p.g { return None; }                                               // one address is full at every level; nothing has been changed
            }
        }
        let batch = if external { None } else { Some(crate::batch_table(&p, self.epoch, &es)) };
        let old_top = self.top();
        let (outs, target, es) = loop {
            // In a flush the entries already in the index go first: placed top-down they always fit again (each slot keeps at least as
            // many of them as before), so anything left over is new.
            let mut all: Vec<Entry> = if external { Vec::new() } else { es.clone() };
            for i in 0..=target { if let Some(t) = &self.levels[i] { for s in &t.slots { all.extend(s.iter().cloned()); } } }
            let n_old = all.len() - if external { 0 } else { es.len() }; if external { all.extend(es.iter().cloned()); }
            let mut outs: Vec<Option<Table>> = (0..=target).map(|_| None).collect(); let mut rest = all; if self.rev_place && !external { rest.reverse(); }
            for i in (0..=target).rev() {
                if rest.is_empty() && !(self.keep_empty && i == 0) { break; }
                let (slots, left) = crate::place(&p, i, &rest);
                outs[i] = Some(Table::build(&p, Kind::Level(i), p.j(i), slots)); rest = left;
            }
            if rest.is_empty() { break (outs, target, es); }
            if external {
                let out: std::collections::HashSet<u64> = rest.iter().map(|e| e.seq).collect();
                let kept: Vec<Entry> = es.iter().filter(|e| !out.contains(&e.seq)).cloned().collect();
                assert!(kept.len() + rest.len() == es.len() && n_old + kept.len() == outs.iter().flatten().map(|t| t.count()).sum::<usize>(), "an entry of the index did not fit");
                self.left = rest; break (outs, target, kept);
            }
            target += 1; if target >= p.g { return None; }                                               // one address is full at every level; nothing has been changed
        };
        if external && es.is_empty() { return None; }                                                    // nothing was placed; nothing has been changed yet
        let mut outs = outs;
        // A dictionary always has at least one table: with no entry anywhere it keeps an all-empty table at level 0 (a quiet first epoch).
        if outs.iter().all(|o| o.is_none()) && (target + 1..p.g).all(|i| self.levels[i].is_none()) { outs[0] = Some(Table::build(&p, Kind::Level(0), p.j(0), vec![Vec::new(); 1usize << p.j(0)])); }
        crate::par::tick("build tables", &mut tm);
        // test hook of the referee of the ledger proofs (`foldlog reviewh indexrow`; inert unless `review_h::CORRUPT_ADDR` is set): commit the row of this
        // address, in the highest rewritten table that holds a cell there, with one wrong field (the same change as the `attack` hook below).
        { let a = crate::review_h::CORRUPT_ADDR.swap(u64::MAX, std::sync::atomic::Ordering::Relaxed);
          if a != u64::MAX { for i in (0..=target).rev() { if let Some(t) = outs[i].as_mut() { let s = (a as usize) & ((1 << p.j(i)) - 1);
              if !t.slots[s].is_empty() { let nt = p.g - 1 - i; t.corrupt(s << p.rho, 1 + nt + limbs(), 1); crate::review_h::CORRUPT_LEVEL.store(i as u64, std::sync::atomic::Ordering::Relaxed); break; } } } } }
        if let Some(victim) = self.attack.take() {
            let (lh, addr) = label_id(&victim);
            for i in (0..=target).rev() {
                let t = match outs[i].as_mut() { Some(t) => t, None => continue };
                let s = (addr as usize) & ((1 << p.j(i)) - 1);
                if let Some(c) = t.slots[s].iter().position(|e| e.lh == lh) {
                    let nt = p.g - 1 - i; let cw = t.kind.cw(&p);
                    let l = limbs();
                    let col = match self.attack_kind { 0 => c * cw + 1 + nt + l,              // value hash
                        1 => c * cw,                                                         // occupancy flag
                        2 => c * cw + 1 + nt,                                                // label hash
                        3 => c * cw + 1 + nt + 2 * l,                                        // epoch stamp
                        _ => ((c + 1) % p.b) * cw + 1 + nt + l };                            // a neighbouring cell of the same bucket
                    if self.attack_kind == 5 { t.recode(s << p.rho, c * cw); break; }      // occupancy flag 1 re-encoded as 1 + p
                    t.corrupt(s << p.rho, col, if self.attack_kind == 1 { crate::gf::P - 1 } else { 1 }); break;
                }
            }
        }
        if let Some((victim, seed)) = self.amb.take() {
            let (lh, addr) = label_id(&victim);
            for i in (0..=target).rev() {
                let t = match outs[i].as_mut() { Some(t) => t, None => continue };
                let s = (addr as usize) & ((1 << p.j(i)) - 1);
                if let Some(c) = t.slots[s].iter().position(|e| e.lh == lh) {
                    let mut slots_b = t.slots.clone(); slots_b[s].remove(c);
                    let tb = Table::build(&p, Kind::Level(i), p.j(i), slots_b);       // B: a valid table without the victim's entry
                    let d = t.lde[0].len();
                    let use_a = |x: usize| -> bool { if x % (1 << p.rho) == 0 { return false; } let mut z = seed ^ (x as u64).wrapping_mul(0x9E3779B97F4A7C15); z ^= z >> 31; z = z.wrapping_mul(0xBF58476D1CE4E5B9); z ^= z >> 29; z & 1 == 1 };
                    let word: Vec<Vec<u64>> = (0..t.lde.len()).map(|k| (0..d).map(|x| if use_a(x) { t.lde[k][x] } else { tb.lde[k][x] }).collect()).collect();
                    let bcoefs = tb.coefs.clone(); t.commit_word(word, tb.lde); if self.amb_pin_b { t.pin = crate::table::pin_of(&bcoefs, &t.tree.root()); } break;
                }
            }
        }
        if self.bad_pin { if let Some(t) = outs.iter_mut().rev().flatten().next() { t.pin = t.pin.add(E::ONE); } }
        if self.shift_deg { if let Some(t) = outs.iter_mut().rev().flatten().next() { t.degree_shift(&p, 1, 12345); } }
        // The target of a transition is the highest level whose table (root and pin) changes, or 0 if nothing changes (an epoch
        // without entries).  The levels were chosen by entry count; a level among them that comes out exactly as it was is left alone.
        let same = |o: &Option<Table>, l: &Option<Arc<Table>>| match (o, l) { (None, None) => true, (Some(a), Some(b)) => a.root() == b.root() && a.pin == b.pin, _ => false };
        let target = (0..=target).rev().find(|i| !same(&outs[*i], &self.levels[*i])).unwrap_or(0); outs.truncate(target + 1);
        // The new tables and their lookup chain are committed first; the merge proof absorbs the chain's final transcript state before
        // its query positions are drawn, and the chain audit is opened at the same positions.
        let olds: Vec<Option<Arc<Table>>> = (0..=target).map(|i| self.levels[i].clone()).collect();
        for (i, o) in outs.into_iter().enumerate() { self.levels[i] = o.map(Arc::new); }
        self.rebuild_chain(if self.incremental { Some(target) } else { None });
        let top = self.top().unwrap(); crate::par::tick("lookup chain", &mut tm);
        let shared = shared_on();
        let bind = statement(if external { ST_FLUSH } else { ST_TRANSITION }, old_dg.as_ref(), &self.digest(), Some(&self.chain.as_ref().unwrap().end.st));
        let merge = {
            let mut tabs: Vec<(&Table, bool)> = Vec::new(); if let Some(b) = &batch { tabs.push((b, false)); }
            for i in 0..=target { if let Some(t) = &olds[i] { tabs.push((&**t, false)); } if let Some(t) = &self.levels[i] { tabs.push((&**t, true)); } }
            let ext = if external { Some(self.ext_override.as_deref().unwrap_or(&es[..])) } else { None };
            let (pf, ok) = merge::prove(&p, &tabs, 0, !self.strict, self.merge_nonce, None, ext, if shared { Some(&bind) } else { None }); assert!(ok || !self.strict); pf
        };
        crate::par::tick("merge proof (total)", &mut tm);
        let sh = if shared { Some((&merge.us[..], target)) } else { None };
        let audit = if suffix_audit && suffix_allowed(&p) && old_top == Some(top) && target < top { self.audit_shared(target + 1, false, sh) } else { self.audit_shared(top, true, sh) };
        Some(Transition { target, batch_logn: batch.as_ref().map(|b| b.logn).unwrap_or(0), batch_root: batch.as_ref().map(|b| b.root()).unwrap_or([0u8; 32]), batch_pin: batch.as_ref().map(|b| b.pin).unwrap_or(E::ZERO), merge, audit })
    }
}
