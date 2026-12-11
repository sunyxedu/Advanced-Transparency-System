//! Minimal data-parallel helpers on std::thread::scope.  FOLDLOG_THREADS selects the thread count (default 1).
use std::sync::OnceLock;
pub fn threads() -> usize { static T: OnceLock<usize> = OnceLock::new(); *T.get_or_init(|| std::env::var("FOLDLOG_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(1).max(1)) }
/// out[i] = f(i) for i in 0..n
pub fn map<T: Send, F: Fn(usize) -> T + Sync>(n: usize, f: F) -> Vec<T> {
    let t = threads().min(n.max(1));
    if t <= 1 || n < 2 { return (0..n).map(f).collect(); }
    let chunk = n.div_ceil(t); let mut parts: Vec<Vec<T>> = Vec::new();
    std::thread::scope(|s| {
        let hs: Vec<_> = (0..t).map(|k| { let f = &f; s.spawn(move || { let (a, b) = (k * chunk, ((k + 1) * chunk).min(n)); (a..b.max(a)).map(f).collect::<Vec<T>>() }) }).collect();
        for h in hs { parts.push(h.join().unwrap()); }
    });
    parts.into_iter().flatten().collect()
}
/// run f on every element of a slice of independent work items (e.g. one column each)
pub fn each<T: Send, F: Fn(usize, &mut T) + Sync>(items: &mut [T], f: F) {
    let t = threads().min(items.len().max(1));
    if t <= 1 { for (i, x) in items.iter_mut().enumerate() { f(i, x); } return; }
    let chunk = items.len().div_ceil(t);
    std::thread::scope(|s| { for (k, part) in items.chunks_mut(chunk).enumerate() { let f = &f; s.spawn(move || { for (i, x) in part.iter_mut().enumerate() { f(k * chunk + i, x); } }); } });
}

/// coarse wall-clock profile, printed by `report()` when FOLDLOG_PROF is set
pub static PROF: std::sync::Mutex<Vec<(&'static str, f64)>> = std::sync::Mutex::new(Vec::new());
pub fn tick(name: &'static str, t: &mut std::time::Instant) { let d = t.elapsed().as_secs_f64(); let mut p = PROF.lock().unwrap(); if let Some(e) = p.iter_mut().find(|e| e.0 == name) { e.1 += d; } else { p.push((name, d)); } *t = std::time::Instant::now(); }
pub fn report() { if std::env::var("FOLDLOG_PROF").is_ok() { for (n, d) in PROF.lock().unwrap().iter() { eprintln!("prof {:<24} {:.3}s", n, d); } } }

/// base-field elements that went through low-degree extension and were hashed into a commitment
pub static COMMITTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub fn count(n: usize) { COMMITTED.fetch_add(n as u64, std::sync::atomic::Ordering::Relaxed); }
