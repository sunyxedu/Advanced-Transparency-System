//! Multiset-transfer argument: the occupied cells of the output tables are exactly the occupied
//! cells of the input tables (as full vectors: address components at every grid level >= mmin, payload).
use crate::fri::{self, Opening, Params};
use crate::gf::{self, E};
use crate::merkle::{self, Transcript, H};
use crate::ntt;
use crate::table::{cell_cols, commit_cols, lde_cols, pay, phi, pin_comb, pin_point, pins_on, Entry, Kind, Table};
use sha2::{Digest, Sha256};

/// `pin`: the out-of-domain pin of the table.  For a level table it is published in the digest and shared by every proof that uses the
/// table.  A batch table is used by one proof only; its pin is sent with the transition and makes the table's polynomials determined
/// before the challenges of the multiset argument are drawn, also below the unique-decoding bound.
pub struct TabPub { pub kind: Kind, pub logn: usize, pub root: H, pub is_out: bool, pub pin: Option<E> }
/// (z0, kappa, pin value) of a table whose pin this proof must respect
fn pin_data(t: &TabPub) -> Option<(E, E, E)> { if !pins_on() { return None; } t.pin.map(|v| { let (z0, kappa) = pin_point(&t.root); (z0, kappa, v) }) }
/// the same for the multiplicity commitment of an output table in inclusion mode
fn mpin_data(tp: &TabProof) -> Option<(E, E, E)> { if !pins_on() { return None; } match (&tp.mult_root, tp.mult_pin) { (Some(r), Some(v)) => { let (z0, kappa) = pin_point(r); Some((z0, kappa, v)) } _ => None } }
/// The helper columns of all tables are committed under one root and the quotient columns under another (`MergeProof::aux_root`,
/// `q_root`): mixed-size commitments, so one path per query opens the rows of every table on the fold path.
#[derive(Clone)]
pub struct TabProof { pub ev_main: Vec<E>, pub ev_w: Vec<E>, pub ev_q: E, pub w0: E,
                      /// inclusion mode, output tables only: commitment to the 0/1 multiplicity columns (made before any challenge), its
                      /// out-of-domain pin (absorbed before gamma and theta) and the columns' values at z
                      pub mult_root: Option<H>, pub mult_pin: Option<E>, pub ev_m: Vec<E> }
#[derive(Clone)]
pub struct RowOpen { pub main: Vec<u64>, pub pm: Vec<H>, pub aux: Vec<u64>, pub q: Vec<u64>, pub mult: Vec<u64>, pub pmu: Vec<H> }
/// `pa`, `pq`: the paths of this query in the two mixed-size commitments
#[derive(Clone)]
pub struct Query { pub ops: Vec<Opening>, pub rows: Vec<Vec<RowOpen>>, pub pa: Vec<H>, pub pq: Vec<H> }
#[derive(Clone)]
pub struct MergeProof { pub tabs: Vec<TabProof>, pub aux_root: H, pub q_root: H, pub groots: Vec<H>, pub fin: Vec<E>, pub queries: Vec<Query>,
                        /// size if the Merkle paths were sent as one deduplicated multiproof per tree (computed, not the encoding verified here)
                        pub multi_bytes: usize,
                        /// prover side only, not part of the proof: the 64-bit draws behind the query positions, for the audit of the
                        /// lookup chain that shares them (a verifier recomputes them)
                        pub us: Vec<u64> }
/// What a proof shares with the audit of the lookup chain that travels with it: the draws behind the query positions (each argument
/// reduces them modulo its own domain size) and, per query and level, the opened and authenticated row of that level's output table.
pub struct Shared { pub us: Vec<u64>, pub rows: Vec<Vec<Option<Vec<u64>>>> }
const DG: usize = gf::DEG;
/// number of proofs whose multiproof encoding was checked (FOLDLOG_CHECK_MULTI)
pub static MULTI_CHECKS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Attack hook (degree shift): add beta * (X^n - 1) to one helper column of the last output table.  Its values on H do not change, so every
/// constraint still holds, but its constant coefficient moves by -beta, which lets a cheating prover balance any multiset mismatch if the
/// verifier only tests the helper columns through quotients (which bounds their degree by n instead of n - 1).
pub static SUMSHIFT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// ext-valued polynomial from DG base-coefficient columns, evaluated at z
fn eval_ext(cols: &[Vec<u64>], z: E) -> E { let mut r = E::ZERO; for d in 0..DG { r = r.add(E::unit(d).mul(ntt::eval_at(&cols[d], z))); } r }
pub fn class_of(p: &Params, logn: usize) -> usize { assert!(logn >= p.j0 && (logn - p.j0) % p.a == 0); (logn - p.j0) / p.a }
fn pows(x: E, n: usize) -> Vec<E> { let mut v = vec![E::ONE; n]; for i in 1..n { v[i] = v[i - 1].mul(x); } v }

/// `incl`: inclusion mode (every input cell occurs among the output cells); the multiplicity commitments are bound here, before gamma and theta
/// Binding of an input multiset of entries that the verifier holds exactly (the pending tags of the ledger).
fn ext_hash(ext: Option<&[Entry]>) -> H {
    let es = match ext { None => return [0u8; 32], Some(es) => es };
    let l = crate::table::limbs(); let mut h = Sha256::new(); h.update([0x45u8]); h.update((es.len() as u64).to_le_bytes());
    for e in es { h.update(e.addr.to_le_bytes()); for x in &e.lh[..l] { h.update(x.to_le_bytes()); } for x in &e.vh[..l] { h.update(x.to_le_bytes()); } h.update(e.epoch.to_le_bytes()); h.update(e.seq.to_le_bytes()); }
    h.finalize().into()
}
/// sum over the entries of 1 / (theta - fingerprint), computed directly from the entries (verifier side of the balance).
/// None if theta equals the fingerprint of an entry (probability about |X| / |K|): the sum is undefined and the proof is rejected.
pub fn ext_sum(p: &Params, mmin: usize, gp: &[E], theta: E, es: &[Entry]) -> Option<E> {
    let blk = 4096usize; let nb = es.len().div_ceil(blk);
    let parts: Vec<Option<E>> = crate::par::map(nb, |b| {
        let part = &es[b * blk..((b + 1) * blk).min(es.len())];
        let mut den: Vec<E> = part.iter().map(|e| { let kind = Kind::Batch(e.epoch); let cols = cell_cols(p, kind, e); let get = |c: usize| E::b(cols[c]); theta.sub(phi(p, kind, 0, mmin, gp, E::ZERO, 0, &get)) }).collect();
        if den.iter().any(|d| d.is_zero()) { return None; }
        gf::batch_inv(&mut den); Some(den.iter().fold(E::ZERO, |a, x| a.add(*x))) });
    let mut s = E::ZERO; for x in parts { s = s.add(x?); } Some(s)
}
fn start(pubs: &[TabPub], mmin: usize, incl: Option<(u64, usize)>, mroots: &[Option<H>], mpins: &[Option<E>], ext: &H) -> Transcript {
    let mut tr = Transcript::new(if incl.is_some() { &b"include"[..] } else { &b"merge"[..] }); tr.absorb(&(mmin as u64).to_le_bytes()); tr.absorb(ext);
    if let Some((s0, k)) = incl { tr.absorb(&s0.to_le_bytes()); tr.absorb(&(k as u64).to_le_bytes()); }
    for (n, (t, m)) in pubs.iter().zip(mroots.iter()).enumerate() {
        tr.absorb(&t.kind.tag()); tr.absorb(&[t.logn as u8, t.is_out as u8]); tr.absorb(&t.root);
        if pins_on() { if let Some(v) = t.pin { tr.absorb_e(&[v]); } }
        if incl.is_some() { tr.absorb(&m.unwrap_or([0u8; 32])); if pins_on() { if let Some(v) = mpins[n] { tr.absorb_e(&[v]); } } }
    }
    tr
}
/// Constraint value for one row; `cs` random-combination slots per cell.
/// Equality mode (mv = None):      occ^2 - occ,   w (theta - phi) - occ.
/// Inclusion mode, output tables (mv = (columns, s0, K)); per cell the extra columns are m, u, b_0..b_{K-1}:
///   occ^2 - occ,   w (theta - phi) - m occ,   m^2 - m,   u - occ (1 - m),   u (sum 2^i b_i - (stamp - s0 - 1)),   b_i^2 - b_i.
/// So an occupied cell is either matched by an earlier cell (m = 1) or new (u = 1) with its epoch stamp in (s0, s0 + 2^K].
fn constraint(p: &Params, kind: Kind, logn: usize, mmin: usize, gp: &[E], theta: E, lp: &[E], x: E, get: &dyn Fn(usize) -> E, w: &dyn Fn(usize) -> E,
              mv: Option<(&dyn Fn(usize) -> E, u64, usize)>, cs: usize) -> E {
    let cw = kind.cw(p); let mut acc = E::ZERO;
    for c in 0..p.b {
        let occ = get(c * cw); let f = phi(p, kind, logn, mmin, gp, x, c, get); let l = &lp[cs * c..cs * (c + 1)];
        acc = acc.add(l[0].mul(occ.mul(occ).sub(occ)));
        match mv {
            None => { acc = acc.add(l[1].mul(w(c).mul(theta.sub(f)).sub(occ))); }
            Some((m, s0, k)) => {
                let mw = 2 + k; let mm = m(c * mw); let u = m(c * mw + 1);
                let nt = match kind { Kind::Level(i) => p.g - 1 - i, Kind::Batch(_) => 0 };
                let stamp = get(c * cw + 1 + nt + 2 * crate::table::limbs()); let mut d = E::ZERO;   // the epoch column follows the label and value limbs
                for i in 0..k { let b = m(c * mw + 2 + i); d = d.add(b.mulb(1u64 << i)); acc = acc.add(l[5 + i].mul(b.mul(b).sub(b))); }
                acc = acc.add(l[1].mul(w(c).mul(theta.sub(f)).sub(mm.mul(occ)))).add(l[2].mul(mm.mul(mm).sub(mm)))
                         .add(l[3].mul(u.sub(occ.mul(E::ONE.sub(mm))))).add(l[4].mul(u.mul(d.sub(stamp.sub(E::b(s0 + 1))))));
            }
        }
    }
    acc
}
/// FRI input of one table at domain point x.  For every committed column f it contains both the quotient (f - f(z))/(X - z) and f itself:
/// the quotient ties the claimed evaluation to f, the raw term bounds deg f < n exactly (a quotient alone only gives deg f <= n).
/// The exact bound matters: the sum over H of W = sum of the helper columns equals n * W(0) only when deg W < n (see SUMSHIFT), and it
/// keeps the polynomials certified here identical to the ones certified by the lookup chain.  (W - w0)/X low-degree gives W(0) = w0.
/// `inv` = 1/(x - z).  `pin` = (1/(x - z0), kappa, pin value): the pin quotient of the table's main columns; `mpin`: the same for the
/// multiplicity columns.
fn deep(p: &Params, tp: &TabProof, main: &[u64], aux: &[u64], q: &[u64], mult: &[u64], x: u64, inv: E, pin: Option<(E, E, E)>, mpin: Option<(E, E, E)>, ep: &[E]) -> E {
    let (mut acc, mut raw) = (E::ZERO, E::ZERO); let mut k = 0; let mut wsum = E::ZERO;
    let kk = main.len() + mult.len() + p.b + 1;
    for (v, e) in main.iter().zip(tp.ev_main.iter()) { let f = E::b(*v); acc = acc.add(ep[k].mul(f.sub(*e))); raw = raw.add(ep[kk + k].mul(f)); k += 1; }
    for (v, e) in mult.iter().zip(tp.ev_m.iter()) { let f = E::b(*v); acc = acc.add(ep[k].mul(f.sub(*e))); raw = raw.add(ep[kk + k].mul(f)); k += 1; }
    for c in 0..p.b { let w = E::from_slice(&aux[DG * c..]); wsum = wsum.add(w); acc = acc.add(ep[k].mul(w.sub(tp.ev_w[c]))); raw = raw.add(ep[kk + k].mul(w)); k += 1; }
    let qv = E::from_slice(q); acc = acc.add(ep[k].mul(qv.sub(tp.ev_q))); raw = raw.add(ep[kk + k].mul(qv));
    let mut out = acc.mul(inv).add(raw).add(ep[2 * kk].mul(wsum.sub(tp.w0)).mulb(gf::inv(x)));
    if let Some((inv0, kappa, v0)) = pin { out = out.add(ep[2 * kk + 1].mul(pin_comb(kappa, main).sub(v0)).mul(inv0)); }
    if let Some((inv0, kappa, v0)) = mpin { out = out.add(ep[2 * kk + 2].mul(pin_comb(kappa, mult).sub(v0)).mul(inv0)); }
    out
}
/// Batching coefficient of table n in the FRI input: the tables of a proof share one sequence of powers of eta (table n uses the
/// powers eta^{off_n}, ..., eta^{off_n + len_n - 1}), so that each layer's input is a combination by distinct powers of one challenge.
fn table_offsets(eta: E, lens: &[usize]) -> Vec<E> { let mut out = Vec::with_capacity(lens.len()); let mut cur = E::ONE; for l in lens { out.push(cur); cur = cur.mul(eta.pow(*l as u64)); } out }
/// number of batching coefficients used by `deep`
fn deep_len(p: &Params, main: usize, mult: usize) -> usize { 2 * (main + mult + p.b + 1) + 3 }
struct Work { aux_lde: Vec<Vec<u64>>, aux_coef: Vec<Vec<u64>>, q_lde: Vec<Vec<u64>>, q_coef: Vec<Vec<u64>>,
              m_lde: Vec<Vec<u64>>, m_tree: Option<merkle::Tree>, m_coef: Vec<Vec<u64>> }
/// Digest arrays for a mixed-size commitment to one kind of column (helper or quotient) of all tables: for every size class that has
/// tables, the digest at position x of the rows of that class's tables (in table order) concatenated.
fn class_arrays(p: &Params, classes: &[usize], ldes: &[&[Vec<u64>]]) -> Vec<(usize, Vec<H>)> {
    let mut cs: Vec<usize> = classes.to_vec(); cs.sort_unstable(); cs.dedup();
    cs.iter().map(|&i| {
        let ns: Vec<usize> = (0..classes.len()).filter(|n| classes[*n] == i).collect(); let d = 1usize << p.dlog(i); let blk = 1024.min(d);
        let w: usize = ns.iter().map(|n| ldes[*n].len()).sum(); crate::par::count(w * d);
        let parts: Vec<Vec<H>> = crate::par::map(d / blk, |b| { let mut row = vec![0u64; w];
            (b * blk..(b + 1) * blk).map(|x| { let mut k = 0; for n in &ns { for col in ldes[*n].iter() { row[k] = col[x]; k += 1; } } merkle::hash_row(&row) }).collect() });
        (p.dlog(i), parts.into_iter().flatten().collect())
    }).collect()
}
/// the size class whose tables live at depth d of a mixed-size commitment, if d is the depth of a class up to `top`
fn class_at(p: &Params, top: usize, d: usize) -> Option<usize> {
    if d < p.dlog(0) || (d - p.dlog(0)) % p.a != 0 { return None; } let i = (d - p.dlog(0)) / p.a; if i <= top { Some(i) } else { None }
}
/// position of a query in the domain of size class i
fn pos(p: &Params, u: u64, i: usize) -> usize { (u as usize) & ((1usize << p.dlog(i)) - 1) }

/// `nonce` != 0 models an attacker re-randomising the transcript: garbage is added at one unopened position of the first auxiliary word.
/// `mult`: None for the equality (merge) argument.  Some(m) for the inclusion argument: m[n] holds, for output table n, one 0/1 byte per
/// cell (slot-major) saying whether the cell is matched by an input cell.
/// `ext`: entries the verifier holds itself; they count as an input of the multiset equality without any committed table.
/// `bind`: absorbed after the last commitment and before the query positions are drawn.  A transition passes the final transcript
/// state of the new lookup chain here, so that the chain audit can use the same positions (`MergeProof::us`).
pub fn prove(p: &Params, tabs: &[(&Table, bool)], mmin: usize, cheat: bool, nonce: u64, mult: Option<(&[Option<Vec<u8>>], u64, usize)>, ext: Option<&[Entry]>, bind: Option<&H>) -> (MergeProof, bool) {
    let pubs: Vec<TabPub> = tabs.iter().map(|(t, o)| TabPub { kind: t.kind, logn: t.logn, root: t.root(), is_out: *o, pin: Some(t.pin) }).collect();
    let incl = mult.is_some(); let inc: Option<(u64, usize)> = mult.map(|m| (m.1, m.2)); let kk = inc.map(|x| x.1).unwrap_or(0); let mw = 2 + kk;
    let mut mwork: Vec<(Vec<Vec<u64>>, Option<merkle::Tree>, Vec<Vec<u64>>)> = Vec::new();
    for (n, (t, o)) in tabs.iter().enumerate() {
        if incl && *o {
            let mv = mult.unwrap().0[n].as_ref().expect("multiplicities for an output table"); let nn = 1usize << t.logn; assert_eq!(mv.len(), nn * p.b);
            let s0 = inc.unwrap().0; let mut cols = vec![vec![0u64; nn]; mw * p.b];
            for s in 0..nn { for c in 0..p.b {
                let mf = mv[s * p.b + c] as u64; cols[c * mw][s] = mf;
                if c < t.slots[s].len() && mf == 0 { cols[c * mw + 1][s] = 1; let d = t.slots[s][c].epoch.wrapping_sub(s0 + 1); for i in 0..kk { cols[c * mw + 2 + i][s] = (d >> i) & 1; } }
            } }
            crate::par::each(&mut cols, |_, c| ntt::intt(c));
            let (l, tree) = commit_cols(p, &cols, t.logn); mwork.push((l, Some(tree), cols));
        } else { mwork.push((vec![], None, vec![])); }
    }
    let mroots: Vec<Option<H>> = mwork.iter().map(|x| x.1.as_ref().map(|t| t.root())).collect();
    let mpins: Vec<Option<E>> = mwork.iter().map(|x| if pins_on() { x.1.as_ref().map(|t| crate::table::pin_of(&x.2, &t.root())) } else { None }).collect();
    let mut tr = start(&pubs, mmin, inc, &mroots, &mpins, &ext_hash(ext)); let gamma = tr.chal(); let theta = tr.chal();
    let gp = pows(gamma, p.g - mmin + pay()); let mut ok = true; let mut tm = std::time::Instant::now();
    let classes: Vec<usize> = tabs.iter().map(|(t, _)| class_of(p, t.logn)).collect();
    let mut work: Vec<Work> = Vec::new();
    for (tn, (t, _)) in tabs.iter().enumerate() {
        let n = 1usize << t.logn; let cw = t.kind.cw(p); let wj = gf::root(t.logn);
        let blk = 256.min(n);
        let parts: Vec<Vec<E>> = crate::par::map(n / blk, |bk| {
            let mut out = vec![E::ZERO; blk * p.b]; let mut x = gf::pow(wj, (bk * blk) as u64);
            for s in bk * blk..(bk + 1) * blk {
                let get = |col: usize| E::b(t.lde[col][s << p.rho]);
                for c in 0..p.b { if t.lde[c * cw][s << p.rho] == 1 { out[(s - bk * blk) * p.b + c] = theta.sub(phi(p, t.kind, t.logn, mmin, &gp, E::b(x), c, &get)); } }
                x = gf::mul(x, wj);
            }
            out });
        let mut den: Vec<E> = parts.into_iter().flatten().collect();
        gf::batch_inv(&mut den);
        if let Some(mv) = mult.and_then(|m| m.0[tn].as_ref()) { for (d, m) in den.iter_mut().zip(mv.iter()) { if *m == 0 { *d = E::ZERO; } } }
        let mut cols = vec![vec![0u64; n]; DG * p.b];
        for s in 0..n { for c in 0..p.b { for d in 0..DG { cols[DG * c + d][s] = den[s * p.b + c].0[d]; } } }
        crate::par::each(&mut cols, |_, c| ntt::intt(c));
        let aux_lde = lde_cols(p, &cols, t.logn);
        let (m_lde, m_tree, m_coef) = std::mem::replace(&mut mwork[tn], (vec![], None, vec![]));
        work.push(Work { aux_lde, aux_coef: cols, q_lde: vec![], q_coef: vec![], m_lde, m_tree, m_coef });
    }
    if SUMSHIFT.load(std::sync::atomic::Ordering::Relaxed) {
        let mut bal = E::ZERO;
        for ((t, o), w) in tabs.iter().zip(work.iter()) {
            let mut w0 = E::ZERO; for c in 0..p.b { let mut a = [0u64; DG]; for d in 0..DG { a[d] = w.aux_coef[DG * c + d][0]; } w0 = w0.add(E(a)); }
            let s = w0.mulb(1u64 << t.logn); bal = if *o { bal.add(s) } else { bal.sub(s) };
        }
        if let Some(ti) = (0..tabs.len()).rev().find(|i| tabs[*i].1) {
            let logn = tabs[ti].0.logn; let n = 1usize << logn; let beta = bal.mulb(gf::inv(n as u64));
            for d in 0..DG { let col = &mut work[ti].aux_coef[d]; col.resize(n + 1, 0); col[0] = gf::sub(col[0], beta.0[d]); col[n] = gf::add(col[n], beta.0[d]); }
            work[ti].aux_lde = lde_cols(p, &work[ti].aux_coef, logn);
        }
    }
    if nonce != 0 { let w = &mut work[0]; w.aux_lde[0][2] = gf::add(w.aux_lde[0][2], nonce % gf::P); }
    let aux_mm = merkle::Mmcs::build(class_arrays(p, &classes, &work.iter().map(|w| &w.aux_lde[..]).collect::<Vec<_>>()));
    tr.absorb(&aux_mm.root());
    crate::par::tick("merge:helper columns", &mut tm);
    let cs = 5 + kk; let lam = tr.chal(); let lp = pows(lam, cs * p.b);
    for ((t, _), w) in tabs.iter().zip(work.iter_mut()) {
        let n = 1usize << t.logn; let n2 = 2 * n; let g = 7u64; let gn = gf::pow(g, n as u64);
        let mc: Vec<Vec<u64>> = crate::par::map(t.coefs.len(), |i| ntt::coset_eval(&t.coefs[i], n2, g));
        let ac: Vec<Vec<u64>> = crate::par::map(w.aux_coef.len(), |i| ntt::coset_eval(&w.aux_coef[i], n2, g));
        let mcs: Vec<Vec<u64>> = crate::par::map(w.m_coef.len(), |i| ntt::coset_eval(&w.m_coef[i], n2, g));
        let w2 = gf::root(t.logn + 1); let blk = 256.min(n2);
        let parts: Vec<Vec<E>> = crate::par::map(n2 / blk, |bk| {
            let mut x = gf::mul(g, gf::pow(w2, (bk * blk) as u64)); let mut out = Vec::with_capacity(blk);
            let zi = [gf::inv(gf::sub(gn, 1)), gf::inv(gf::sub(gf::neg(gn), 1))];
            for k in bk * blk..(bk + 1) * blk {
                let get = |col: usize| E::b(mc[col][k]); let wf = |c: usize| { let mut a = [0u64; DG]; for d in 0..DG { a[d] = ac[DG * c + d][k]; } E(a) };
                let mf = |c: usize| E::b(mcs[c][k]); let mfr: &dyn Fn(usize) -> E = &mf;
                let cv = constraint(p, t.kind, t.logn, mmin, &gp, theta, &lp, E::b(x), &get, &wf, if mcs.is_empty() { None } else { Some((mfr, inc.unwrap().0, kk)) }, cs);
                out.push(cv.mulb(zi[k % 2])); x = gf::mul(x, w2);
            }
            out });
        let qv: Vec<E> = parts.into_iter().flatten().collect(); let qe = ntt::split(&qv);
        let full: Vec<Vec<u64>> = crate::par::map(DG, |d| ntt::coset_interp(&qe[d], g));
        if full.iter().any(|c| c[n..].iter().any(|v| *v != 0)) { ok = false; }
        let qc: Vec<Vec<u64>> = full.iter().map(|c| c[..n].to_vec()).collect();
        w.q_lde = lde_cols(p, &qc, t.logn); w.q_coef = qc;
    }
    let q_mm = merkle::Mmcs::build(class_arrays(p, &classes, &work.iter().map(|w| &w.q_lde[..]).collect::<Vec<_>>()));
    tr.absorb(&q_mm.root());
    crate::par::tick("merge:quotients", &mut tm);
    let z = tr.chal();
    let mut tps: Vec<TabProof> = Vec::new();
    for ((t, _), w) in tabs.iter().zip(work.iter()) {
        let ev_main: Vec<E> = crate::par::map(t.coefs.len(), |i| ntt::eval_at(&t.coefs[i], z));
        let ev_w: Vec<E> = (0..p.b).map(|c| eval_ext(&w.aux_coef[DG * c..DG * c + DG], z)).collect();
        let ev_q = eval_ext(&w.q_coef, z);
        let mut w0 = E::ZERO; for c in 0..p.b { let mut a = [0u64; DG]; for d in 0..DG { a[d] = w.aux_coef[DG * c + d][0]; } w0 = w0.add(E(a)); }
        let ev_m: Vec<E> = w.m_coef.iter().map(|c| ntt::eval_at(c, z)).collect();
        tps.push(TabProof { ev_main, ev_w, ev_q, w0, mult_root: w.m_tree.as_ref().map(|t| t.root()), mult_pin: mpins[tps.len()], ev_m });
    }
    for tp in &tps { tr.absorb_e(&tp.ev_main); tr.absorb_e(&tp.ev_w); tr.absorb_e(&tp.ev_m); tr.absorb_e(&[tp.ev_q, tp.w0]); }
    let eta = tr.chal(); let mus = table_offsets(eta, &tabs.iter().zip(work.iter()).map(|((t, _), w)| deep_len(p, t.coefs.len(), w.m_lde.len())).collect::<Vec<_>>());
    crate::par::tick("merge:evaluations", &mut tm);
    let top = *classes.iter().max().unwrap();
    let contrib = |i: usize, xi: E| -> Option<Vec<E>> {
        let d = 1usize << p.dlog(i); let mut out = vec![E::ZERO; d]; let mut any = false;
        for (n, (t, _)) in tabs.iter().enumerate() {
            if classes[n] != i { continue; } any = true;
            let ep = pows(eta, deep_len(p, t.coefs.len(), work[n].m_lde.len())); let wd = gf::root(p.dlog(i)); let m = xi.mul(mus[n]); let blk = 256.min(d); let pin = pin_data(&pubs[n]); let mpin = mpin_data(&tps[n]); let (o_pin, o_mpin) = (blk, blk * (1 + pin.is_some() as usize));
            let parts: Vec<Vec<E>> = crate::par::map(d / blk, |bk| {
                let (mut rm, mut ra, mut rq) = (vec![0u64; t.lde.len()], vec![0u64; DG * p.b], vec![0u64; DG]); let mut rmu = vec![0u64; work[n].m_lde.len()];
                let mut xs = Vec::with_capacity(blk); let mut x = gf::pow(wd, (bk * blk) as u64); for _ in 0..blk { xs.push(x); x = gf::mul(x, wd); }
                let mut den: Vec<E> = xs.iter().map(|x| E::b(*x).sub(z)).collect(); if let Some((z0, _, _)) = pin { den.extend(xs.iter().map(|x| E::b(*x).sub(z0))); }
                if let Some((z0, _, _)) = mpin { den.extend(xs.iter().map(|x| E::b(*x).sub(z0))); }
                gf::batch_inv(&mut den); let mut o = Vec::with_capacity(blk);
                for (j, idx) in (bk * blk..(bk + 1) * blk).enumerate() {
                    for (k, c) in t.lde.iter().enumerate() { rm[k] = c[idx]; }
                    for (k, c) in work[n].aux_lde.iter().enumerate() { ra[k] = c[idx]; }
                    for dd in 0..DG { rq[dd] = work[n].q_lde[dd][idx]; }
                    for (k, c) in work[n].m_lde.iter().enumerate() { rmu[k] = c[idx]; }
                    o.push(m.mul(deep(p, &tps[n], &rm, &ra, &rq, &rmu, xs[j], den[j], pin.map(|(_, kp, v)| (den[o_pin + j], kp, v)), mpin.map(|(_, kp, v)| (den[o_mpin + j], kp, v)), &ep)));
                }
                o });
            for (idx, v) in parts.into_iter().flatten().enumerate() { out[idx] = out[idx].add(v); }
        }
        if any { Some(out) } else { None }
    };
    let chain = fri::commit(p, top, tr, &|_| [0u8; 32], &contrib, cheat);
    ok &= chain.ok; crate::par::tick("merge:fri", &mut tm);
    let mut end = chain.end.clone(); if let Some(b) = bind { end.absorb(b); }
    let us: Vec<u64> = (0..p.q).map(|_| end.draw64()).collect(); let mut queries = Vec::new();
    for u in &us {
        let idx0 = pos(p, *u, top); let ops = chain.open(p, top, idx0); let mut rows = Vec::new();
        for i in (0..=top).rev() {
            let idx = pos(p, *u, i); let mut rs = Vec::new();
            for (n, (t, _)) in tabs.iter().enumerate() {
                if classes[n] != i { continue; }
                rs.push(RowOpen { main: t.row(idx), pm: t.tree.open(idx), aux: work[n].aux_lde.iter().map(|c| c[idx]).collect(), q: work[n].q_lde.iter().map(|c| c[idx]).collect(),
                                  mult: work[n].m_lde.iter().map(|c| c[idx]).collect(), pmu: work[n].m_tree.as_ref().map(|t| t.open(idx)).unwrap_or_default() });
            }
            rows.push(rs);
        }
        queries.push(Query { ops, rows, pa: aux_mm.open(idx0), pq: q_mm.open(idx0) });
    }
    let mut pf = MergeProof { tabs: tps, aux_root: aux_mm.root(), q_root: q_mm.root(), groots: chain.roots(), fin: chain.fin, queries, multi_bytes: 0, us: us.clone() };
    // deduplicated size: same payload, paths replaced by per-tree multiproofs
    let dtop = p.dlog(top); let rev: Vec<usize> = us.iter().map(|u| merkle::bitrev(pos(p, *u, top), dtop)).collect();
    let mut hashes_plain = 0; for q in &pf.queries { hashes_plain += q.pa.len() + q.pq.len(); for (_, pth) in &q.ops { hashes_plain += pth.len(); } for rs in &q.rows { for r in rs { hashes_plain += r.pm.len() + r.pmu.len(); } } }
    let mut hashes_multi = 2 * merkle::multiproof_siblings(dtop, &rev);
    for i in (0..=top).rev() {
        let idx: Vec<usize> = us.iter().map(|u| pos(p, *u, i)).collect();
        let nt: usize = (0..tabs.len()).filter(|n| classes[*n] == i).map(|n| 1 + work[n].m_tree.is_some() as usize).sum();
        hashes_multi += nt * merkle::multiproof_siblings(p.dlog(i), &idx);
        if i > 0 { let r: Vec<usize> = idx.iter().map(|x| x % p.m(i)).collect(); hashes_multi += merkle::multiproof_siblings(p.dlog(i) - p.a, &r); }
    }
    pf.multi_bytes = pf.bytes() - 32 * hashes_plain + 32 * hashes_multi; crate::par::tick("merge:openings", &mut tm);
    if std::env::var("FOLDLOG_CHECK_MULTI").is_ok() {
        // encode the paths of every tree as a multiproof, decode, and compare with the paths the verifier is given
        let mut sibs_total = 0usize;
        let mut check = |depth: usize, items: Vec<(usize, H, Vec<H>)>, comb: &dyn Fn(usize, usize, &H, &H) -> H| {
            let enc = merkle::compress(depth, &items); let plain: Vec<(usize, H)> = items.iter().map(|x| (x.0, x.1)).collect();
            let dec = merkle::expand_with(depth, &plain, &enc, comb).expect("multiproof decodes");
            assert!(dec.iter().zip(items.iter()).all(|(a, b)| a == &b.2), "multiproof round trip"); sibs_total += enc.len();
        };
        let plain_node = |_: usize, _: usize, a: &H, b: &H| merkle::node(a, b);
        // the two mixed-size commitments: digests of the opened rows of every class, by (depth, position)
        for which in 0..2 {
            let mut inj: std::collections::HashMap<(usize, usize), H> = std::collections::HashMap::new();
            for (qn, u) in us.iter().enumerate() { for i in 0..=top {
                let rs = &pf.queries[qn].rows[top - i]; if rs.is_empty() { continue; }
                let row: Vec<u64> = rs.iter().flat_map(|r| if which == 0 { r.aux.clone() } else { r.q.clone() }).collect(); inj.insert((p.dlog(i), pos(p, *u, i)), merkle::hash_row(&row));
            } }
            let f = |d: usize, r: usize| inj.get(&(d, r)).copied(); let comb = merkle::mmcs_comb(dtop, &f);
            check(dtop, (0..p.q).map(|qn| (rev[qn], inj[&(dtop, pos(p, us[qn], top))], if which == 0 { pf.queries[qn].pa.clone() } else { pf.queries[qn].pq.clone() })).collect(), &comb);
        }
        for i in (0..=top).rev() {
            let lvl = top - i; let mut k = 0; let idx: Vec<usize> = us.iter().map(|u| pos(p, *u, i)).collect();
            for n in 0..tabs.len() {
                if classes[n] != i { continue; }
                let d = p.dlog(i);
                check(d, (0..p.q).map(|qn| { let r = &pf.queries[qn].rows[lvl][k]; (idx[qn], merkle::hash_row(&r.main), r.pm.clone()) }).collect(), &plain_node);
                if !pf.queries[0].rows[lvl][k].pmu.is_empty() { check(d, (0..p.q).map(|qn| { let r = &pf.queries[qn].rows[lvl][k]; (idx[qn], merkle::hash_row(&r.mult), r.pmu.clone()) }).collect(), &plain_node); }
                k += 1;
            }
            if i > 0 { check(p.dlog(i) - p.a, (0..p.q).map(|qn| { let (c, pth) = &pf.queries[qn].ops[top - i]; (idx[qn] % p.m(i), fri::leaf_hash(c), pth.clone()) }).collect(), &plain_node); }
        }
        assert_eq!(sibs_total, hashes_multi, "multiproof size formula");
        MULTI_CHECKS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    (pf, ok)
}

/// Challenges and query draws of a proof, after the structural checks.
struct Pre { gp: Vec<E>, theta: E, lp: Vec<E>, z: E, eta: E, mus: Vec<E>, top: usize, alphas: Vec<E>, xis: Vec<E>, us: Vec<u64>, kk: usize, cs: usize }
/// Structural checks (lengths before any work that depends on them, canonical encodings, one encoding per proof) and the transcript.
fn prepare(p: &Params, pubs: &[TabPub], mmin: usize, pf: &MergeProof, incl: Option<(u64, usize)>, ext: Option<&[Entry]>, bind: Option<&H>) -> Option<Pre> {
    if !p.ok() { return None; }
    // the verifier's own entries enter the fingerprints as field elements: every field must be canonical (an entry with seq + p would
    // be a second way of writing the entry with seq)
    if let Some(es) = ext { let l = crate::table::limbs(); if es.iter().any(|e| !gf::canon(&e.lh[..l]) || !gf::canon(&e.vh[..l]) || e.epoch >= gf::P || e.seq >= gf::P) { return None; } }
    if pf.tabs.len() != pubs.len() || pf.queries.len() != p.q || pubs.is_empty() || (incl.is_some() && ext.is_some()) { return None; }
    if pubs.iter().any(|t| matches!(t.kind, Kind::Level(i) if i >= p.g)) { return None; }                 // a level table belongs to one of the g levels (its cell width depends on the level)
    // mmin > 0 would leave the slot of a low-level cell out of its fingerprint; no caller uses it and the verifier refuses it
    if mmin != 0 || p.q == 0 { return None; }
    let kk = incl.map(|x| x.1).unwrap_or(0); if kk > 40 { return None; } let cs = 5 + kk;
    // groots[0] is unused and must have its one fixed encoding
    let top = pubs.iter().map(|t| if t.logn >= p.j0 && (t.logn - p.j0) % p.a == 0 { (t.logn - p.j0) / p.a } else { usize::MAX }).max().unwrap();
    if top == usize::MAX || top >= p.g || pf.groots.len() != top + 1 || pf.groots[0] != [0u8; 32] || pf.fin.len() != (1 << p.j0) { return None; }
    for (t, tp) in pubs.iter().zip(pf.tabs.iter()) { if tp.ev_main.len() != t.kind.cw(p) * p.b || tp.ev_w.len() != p.b { return None; } }
    for t in pubs { if pins_on() && t.pin.is_none() { return None; } if let Some(v) = t.pin { if !gf::canon_e(&[v]) { return None; } } }
    for (t, tp) in pubs.iter().zip(pf.tabs.iter()) {
        let want = incl.is_some() && t.is_out; if want && !matches!(t.kind, Kind::Level(_)) { return None; }
        if tp.mult_root.is_some() != want || tp.mult_pin.is_some() != (want && pins_on()) || tp.ev_m.len() != if want { (2 + kk) * p.b } else { 0 } { return None; }
        if let Some(v) = tp.mult_pin { if !gf::canon_e(&[v]) { return None; } }
    }
    for tp in &pf.tabs { if !gf::canon_e(&tp.ev_main) || !gf::canon_e(&tp.ev_w) || !gf::canon_e(&tp.ev_m) || !gf::canon_e(&[tp.ev_q, tp.w0]) { return None; } }
    if !gf::canon_e(&pf.fin) { return None; }
    let mroots: Vec<Option<H>> = pf.tabs.iter().map(|t| t.mult_root).collect(); let mpins: Vec<Option<E>> = pf.tabs.iter().map(|t| t.mult_pin).collect();
    let mut tr = start(pubs, mmin, incl, &mroots, &mpins, &ext_hash(ext)); let gamma = tr.chal(); let theta = tr.chal();
    let gp = pows(gamma, p.g - mmin + pay());
    tr.absorb(&pf.aux_root); let lam = tr.chal(); let lp = pows(lam, cs * p.b);
    tr.absorb(&pf.q_root); let z = tr.chal();
    for tp in &pf.tabs { tr.absorb_e(&tp.ev_main); tr.absorb_e(&tp.ev_w); tr.absorb_e(&tp.ev_m); tr.absorb_e(&[tp.ev_q, tp.w0]); }
    let eta = tr.chal(); let mus = table_offsets(eta, &pubs.iter().zip(pf.tabs.iter()).map(|(t, tp)| deep_len(p, t.kind.cw(p) * p.b, tp.ev_m.len())).collect::<Vec<_>>());
    let (alphas, xis, _, mut end) = fri::replay(top, tr, &|_| [0u8; 32], &pf.groots, &pf.fin, None);
    if let Some(b) = bind { end.absorb(b); }
    let us: Vec<u64> = (0..p.q).map(|_| end.draw64()).collect();
    Some(Pre { gp, theta, lp, z, eta, mus, top, alphas, xis, us, kk, cs })
}
/// The identities at z, the balance of the multiset sums, and every query.
fn finish(p: &Params, pubs: &[TabPub], mmin: usize, pf: &MergeProof, incl: Option<(u64, usize)>, ext: Option<&[Entry]>, pre: &Pre) -> bool {
    let (z, eta, top, kk, cs) = (pre.z, pre.eta, pre.top, pre.kk, pre.cs); let mut bal = E::ZERO;
    for (t, tp) in pubs.iter().zip(pf.tabs.iter()) {
        let get = |c: usize| tp.ev_main[c]; let wf = |c: usize| tp.ev_w[c]; let mf = |c: usize| tp.ev_m[c]; let mfr: &dyn Fn(usize) -> E = &mf;
        let cv = constraint(p, t.kind, t.logn, mmin, &pre.gp, pre.theta, &pre.lp, z, &get, &wf, if tp.ev_m.is_empty() { None } else { Some((mfr, incl.unwrap().0, kk)) }, cs);
        if cv != tp.ev_q.mul(z.pow(1u64 << t.logn).sub(E::ONE)) { return false; }
        let s = tp.w0.mulb(1u64 << t.logn); bal = if t.is_out { bal.add(s) } else { bal.sub(s) };
    }
    // outputs minus committed inputs must equal the contribution of the entries the verifier holds itself (zero if there are none)
    let s_ext = match ext { Some(es) => match ext_sum(p, mmin, &pre.gp, pre.theta, es) { Some(s) => s, None => return false }, None => E::ZERO };
    if bal != s_ext { return false; }
    for (qy, u) in pf.queries.iter().zip(pre.us.iter()) {
        let idx0 = pos(p, *u, top); if qy.rows.len() != top + 1 { return false; }
        // digests of the helper rows and of the quotient rows of each size class on this path
        let mut ah: Vec<Option<H>> = vec![None; top + 1]; let mut qh: Vec<Option<H>> = vec![None; top + 1];
        {
            let mut contrib_at = |i: usize, idx: usize| -> Option<E> {
                let rs = &qy.rows[top - i]; let mut acc = E::ZERO; let mut k = 0; let depth = p.dlog(i);
                let x = gf::pow(gf::root(depth), idx as u64); let (mut arow, mut qrow) = (Vec::new(), Vec::new());
                for (n, t) in pubs.iter().enumerate() {
                    if class_of(p, t.logn) != i { continue; }
                    let r = rs.get(k)?; k += 1;
                    if r.main.len() != t.kind.cw(p) * p.b || r.aux.len() != DG * p.b || r.q.len() != DG || r.mult.len() != pf.tabs[n].ev_m.len() { return None; }
                    if !gf::canon(&r.main) || !gf::canon(&r.aux) || !gf::canon(&r.q) || !gf::canon(&r.mult) { return None; }
                    if let Some(mr) = &pf.tabs[n].mult_root { if !merkle::verify(mr, idx, merkle::hash_row(&r.mult), &r.pmu, depth) { return None; } } else if !r.pmu.is_empty() { return None; }
                    if !merkle::verify(&t.root, idx, merkle::hash_row(&r.main), &r.pm, depth) { return None; }
                    arow.extend_from_slice(&r.aux); qrow.extend_from_slice(&r.q);
                    let ep = pows(eta, deep_len(p, r.main.len(), r.mult.len()));
                    let dz = E::b(x).sub(z); if dz.is_zero() { return None; }
                    let inv_at = |z0: E| -> Option<E> { let d = E::b(x).sub(z0); if d.is_zero() { None } else { Some(d.inv()) } };
                    let pin = match pin_data(t) { Some((z0, kp, v)) => Some((inv_at(z0)?, kp, v)), None => None };
                    let mpin = match mpin_data(&pf.tabs[n]) { Some((z0, kp, v)) => Some((inv_at(z0)?, kp, v)), None => None };
                    acc = acc.add(pre.mus[n].mul(deep(p, &pf.tabs[n], &r.main, &r.aux, &r.q, &r.mult, x, dz.inv(), pin, mpin, &ep)));
                }
                if k != rs.len() { return None; }
                if k > 0 { ah[i] = Some(merkle::hash_row(&arow)); qh[i] = Some(merkle::hash_row(&qrow)); }
                Some(pre.xis[i].mul(acc))
            };
            if !fri::verify_path(p, top, idx0, true, &pf.groots, &pre.alphas, &pf.fin, &qy.ops, None, &mut contrib_at) { return false; }
        }
        let d = p.dlog(top);
        if !merkle::mmcs_verify(&pf.aux_root, idx0, d, &|dd| class_at(p, top, dd).and_then(|i| ah[i]), &qy.pa) { return false; }
        if !merkle::mmcs_verify(&pf.q_root, idx0, d, &|dd| class_at(p, top, dd).and_then(|i| qh[i]), &qy.pq) { return false; }
    }
    true
}
/// Per query and level: the opened row of the output table of that level, authenticated against the table's root at the query's position.
fn out_rows(p: &Params, pubs: &[TabPub], pf: &MergeProof, pre: &Pre) -> Option<Vec<Vec<Option<Vec<u64>>>>> {
    let top = pre.top; let mut all = Vec::with_capacity(pf.queries.len());
    for (qy, u) in pf.queries.iter().zip(pre.us.iter()) {
        if qy.rows.len() != top + 1 { return None; } let mut by: Vec<Option<Vec<u64>>> = vec![None; p.g];
        for i in 0..=top {
            let rs = &qy.rows[top - i]; let mut k = 0; let idx = pos(p, *u, i);
            for t in pubs {
                if class_of(p, t.logn) != i { continue; } let r = rs.get(k)?; k += 1;
                if !t.is_out || t.kind != Kind::Level(i) { continue; }
                if r.main.len() != t.kind.cw(p) * p.b || !gf::canon(&r.main) || !merkle::verify(&t.root, idx, merkle::hash_row(&r.main), &r.pm, p.dlog(i)) { return None; }
                if by[i].is_some() { return None; } by[i] = Some(r.main.clone());
            }
        }
        all.push(by);
    }
    Some(all)
}
/// `incl`: None for the equality argument; Some((s0, K)) for the inclusion argument with new cells stamped in (s0, s0 + 2^K].
pub fn verify(p: &Params, pubs: &[TabPub], mmin: usize, pf: &MergeProof, incl: Option<(u64, usize)>, ext: Option<&[Entry]>) -> bool { verify_shared(p, pubs, mmin, pf, incl, ext, None).0 }
/// The verdict on the proof and, when the proof is well formed and the rows of its output tables are authentic, what the audit of the
/// lookup chain reuses from it (see `prove` for `bind`).  The second part does not depend on the verdict.
pub fn verify_shared(p: &Params, pubs: &[TabPub], mmin: usize, pf: &MergeProof, incl: Option<(u64, usize)>, ext: Option<&[Entry]>, bind: Option<&H>) -> (bool, Option<Shared>) {
    let pre = match prepare(p, pubs, mmin, pf, incl, ext, bind) { Some(x) => x, None => return (false, None) };
    let rows = out_rows(p, pubs, pf, &pre); let ok = finish(p, pubs, mmin, pf, incl, ext, &pre);
    (ok, rows.map(|r| Shared { us: pre.us.clone(), rows: r }))
}
impl MergeProof {
    pub fn bytes(&self) -> usize {
        let mut s = 64;
        for t in &self.tabs { s += 8 * DG * (t.ev_main.len() + t.ev_w.len() + t.ev_m.len() + 2) + if t.mult_root.is_some() { 32 } else { 0 } + if t.mult_pin.is_some() { 8 * DG } else { 0 }; }
        s += 32 * self.groots.len() + 8 * DG * self.fin.len();
        for q in &self.queries {
            s += 32 * (q.pa.len() + q.pq.len());
            for (c, pth) in &q.ops { s += 8 * DG * c.len() + 32 * pth.len(); }
            for rs in &q.rows { for r in rs { s += 8 * (r.main.len() + r.aux.len() + r.q.len() + r.mult.len()) + 32 * (r.pm.len() + r.pmu.len()); } }
        }
        s
    }
}
