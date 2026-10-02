//! Finite diagnostics for the laminar demand lemma, not a randomness test.
use super::*;

#[derive(Clone, Copy, Debug)]
struct Window { interval: Interval, first: usize, last: usize }
impl Window {
    fn len(self) -> usize { self.last + 1 - self.first }
    fn contains(self, other: Self) -> bool { self.first <= other.first && other.last <= self.last }
}
fn windows(end: usize) -> Vec<Window> {
    let mut result = Vec::new();
    for height in 2..=end.ilog2() {
        let size = 1 << height;
        for close in (size..=end).step_by(size) {
            let last = close + 3 * size / 4;
            if last <= end { result.push(Window { interval: Interval { start: close - size, height }, first: close + size / 2 + 1, last }); }
        }
    }
    result
}

#[test]
fn perfect_search_windows_are_laminar_with_unique_deadlines_and_bounded_scale_mass() {
    let all = windows(4096); let context = ScheduledPerfectContext::new([61; 32], 4, 1).unwrap();
    let mut deadlines = std::collections::BTreeSet::new(); let mut nested = 0;
    for &a in &all {
        let w = context.window(a.interval).unwrap();
        assert_eq!((w.producer_start, w.disclosure), (a.first, Some(a.last)));
        assert!(deadlines.insert(a.last)); let h = a.last.ilog2() as usize + 1;
        for tick in a.first..=a.last { assert_eq!(tick.ilog2() as usize + 1, h); }
        let mut mass = vec![0; h];
        for &b in &all {
            if a.last < b.first || b.last < a.first { continue; }
            assert!(a.contains(b) || b.contains(a));
            if a.contains(b) {
                mass[b.interval.height as usize - 2] += b.len();
                if a.interval != b.interval { assert!(b.last < a.last && b.interval.height < a.interval.height); nested += 1; }
            }
        }
        assert!(mass.iter().all(|&length| length <= a.len())); assert!(mass.iter().sum::<usize>() <= h * a.len());
    }
    assert_eq!(all.len(), 2036); assert!(nested > all.len());
}

fn fits(windows: &[Window], demand: &[usize], rate: usize) -> bool {
    windows.iter().all(|&parent| windows.iter().zip(demand).filter(|(child, _)| parent.contains(**child))
        .map(|(_, &work)| work).sum::<usize>() <= rate * parent.len())
}
// One model spends an entire remaining tick budget in ascending height. The
// other recomputes the earliest deadline after EACH unit of service. Neither
// invokes the archive controller or its job-step accounting.
fn run(windows: &[Window], demand: &[usize], rate: usize, by_height: bool) -> (bool, Vec<(usize, usize, usize)>) {
    let mut remaining = demand.to_vec(); let mut trace = Vec::new();
    let first = windows.iter().map(|w| w.first).min().unwrap(); let last = windows.iter().map(|w| w.last).max().unwrap();
    for tick in first..=last {
        let mut budget = rate;
        while budget != 0 {
            let chosen = windows.iter().enumerate().filter(|(i, w)| w.first <= tick && remaining[*i] != 0)
                .min_by_key(|(_, w)| if by_height { w.interval.height as usize } else { w.last }).map(|(i, _)| i);
            let Some(i) = chosen else { break; };
            let used = if by_height { budget.min(remaining[i]) } else { 1 };
            remaining[i] -= used; budget -= used;
            if let Some((old_tick, old_i, work)) = trace.last_mut() {
                if (*old_tick, *old_i) == (tick, i) { *work += used; continue; }
            }
            trace.push((tick, i, used));
        }
        if windows.iter().zip(&remaining).any(|(w, &work)| w.last == tick && work != 0) { return (false, trace); }
    }
    (remaining.iter().all(|&work| work == 0), trace)
}
fn exhaust(windows: &[Window], choices: &[usize], rate: usize, counts: &mut [usize; 3]) {
    let cases = choices.iter().product();
    for mut code in 0..cases {
        let demand: Vec<_> = choices.iter().map(|&base| { let work = code % base; code /= base; work }).collect();
        let feasible = fits(windows, &demand, rate); let actual = run(windows, &demand, rate, true);
        assert_eq!(actual.0, feasible, "rate={rate}, demand={demand:?}, windows={windows:?}");
        assert_eq!(actual, run(windows, &demand, rate, false));
        counts[0] += 1; counts[1 + usize::from(!feasible)] += 1;
    }
}

#[test]
fn perfect_search_nested_demand_criterion_matches_exhaustive_edf_and_overloads() {
    let all = windows(256); let mut counts = [0; 3];
    for height in 2..=5 {
        let parent = all.iter().find(|w| w.interval == Interval { start: 0, height }).unwrap();
        let family: Vec<_> = all.iter().copied().filter(|&w| parent.contains(w)).collect();
        for rate in 0..=3 {
            let choices: Vec<_> = family.iter().map(|w| rate * w.len() + 2).collect();
            exhaust(&family, &choices, rate, &mut counts);
        }
    }
    let parent = all.iter().find(|w| w.interval == Interval { start: 0, height: 6 }).unwrap();
    let family: Vec<_> = all.iter().copied().filter(|&w| parent.contains(w)).collect(); assert_eq!(family.len(), 8);
    for rate in 1..=3 { exhaust(&family, &[4; 8], rate, &mut counts); }
    // Disjoint root windows, each with a nested child, also share the service
    // timeline; zero-demand parents allow every subset of these jobs.
    let family: Vec<_> = all.iter().copied().filter(|w| (25 <= w.first && w.last <= 28) || (41 <= w.first && w.last <= 44)).collect();
    assert_eq!(family.len(), 4);
    for rate in 0..=3 { exhaust(&family, &[5; 4], rate, &mut counts); }
    assert_eq!(counts, [206578, 92187, 114391]);
    eprintln!("perfect demand diagnostics: {} assignments, {} feasible, {} overloaded", counts[0], counts[1], counts[2]);
}
