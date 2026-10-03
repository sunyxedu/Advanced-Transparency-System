use super::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug)]
struct Job { interval: Interval, begin: usize, end: usize }
fn jobs(through: usize) -> Vec<Job> {
    let mut jobs = Vec::new();
    for height in 1..=through.ilog2() {
        let mass = 1usize << height;
        for end in (mass..=through).step_by(mass) {
            let (begin, disclosure) = if height == 1 { (end, end + 1) } else { (end + mass / 2, end + 3 * mass / 4) };
            if disclosure <= through { jobs.push(Job { interval: Interval { start: end - mass, height }, begin, end: disclosure }); }
        }
    }
    jobs
}
fn contained(a: Job, b: Job) -> bool { a.begin >= b.begin && a.end <= b.end }

#[test]
fn all_set_windows_charge_coincident_pair_demands_and_have_two_constant_time_releases() {
    let context = SetChainContext::new([0x91; 32]); let schedule = SetChainSchedule::new(context, 128).unwrap();
    let through = 4101usize; let all = jobs(through); let mut tied = 0; let mut starts = BTreeMap::<usize, Vec<Interval>>::new();
    let mut ends = BTreeMap::<usize, Vec<Interval>>::new(); let mut release_count = 0;
    for &job in &all {
        let i = job.interval; let mass = i.end().unwrap() - i.start; let window = schedule.window(i).unwrap();
        assert_eq!((window.prepare_start - 1, window.disclosure), (job.begin, job.end));
        assert_eq!(window.deadline, i.end().unwrap() + mass);
        assert_eq!(window.finalize_start, job.end + 1);
        assert_eq!(window.deadline, crate::set_chain_ready_at(i).unwrap());
        for child in [i.children().unwrap().0, i.children().unwrap().1] {
            let ready = child.end().unwrap() + if child.height == 0 { 0 } else { 1usize << child.height };
            assert!(ready < window.prepare_start);
        }
        assert!(window.solo_prepare_quota * (job.end - job.begin) >= (32 * window.trial_limit + 7) * mass);
        assert!(window.finalize_quota * (window.deadline - window.disclosure) >= 230 * mass);
        assert!(window.audit_quota * (window.deadline - window.disclosure) >= 49 * mass);
        for t in job.begin + 1..=job.end { assert_eq!(t.ilog2(), job.end.ilog2()); }
        starts.entry(job.begin + 1).or_default().push(i); ends.entry(job.end).or_default().push(i);
        let mut per_height = BTreeMap::<u32, usize>::new();
        for &other in &all {
            if job.end == other.end { assert_eq!(job.begin, other.begin); }
            if job.begin < other.end && other.begin < job.end {
                assert!(contained(job, other) || contained(other, job));
                if job.interval.height < other.interval.height { assert!(job.end <= other.end); }
            }
            if contained(other, job) { *per_height.entry(other.interval.height).or_default() += other.end - other.begin; }
        }
        assert!(per_height.values().all(|&length| length <= job.end - job.begin));
        let sum: usize = per_height.values().sum();
        assert!(sum <= (job.end.ilog2() as usize + 1) * (job.end - job.begin));
    }
    // Also enumerate releases whose disclosure falls beyond the finite prefix.
    // They are absent from `all` and still must be returned by the direct API.
    for height in 1..=through.ilog2() {
        let mass = 1usize << height;
        for end in (mass..=through).step_by(mass) {
            let start = if height == 1 { end + 1 } else { end + mass / 2 + 1 };
            let disclosure = if height == 1 { end + 1 } else { end + 3 * mass / 4 };
            if start <= through && disclosure > through {
                starts.entry(start).or_default().push(Interval { start: end - mass, height });
            }
        }
    }
    for t in 0..=through {
        let mut expected_starts = starts.remove(&t).unwrap_or_default(); expected_starts.sort_by_key(|i| i.height);
        let mut expected_ends = ends.remove(&t).unwrap_or_default(); expected_ends.sort_by_key(|i| i.height);
        assert!(expected_starts.len() <= 2 && expected_ends.len() <= 2);
        let actual: Vec<_> = schedule.prepare_releases(t).into_iter().flatten().collect();
        assert_eq!(actual, expected_starts); release_count += actual.len();
        assert_eq!(schedule.disclosures(t).into_iter().flatten().collect::<Vec<_>>(), expected_ends);
        assert_eq!(schedule.audit_releases(t + 1), schedule.disclosures(t));
        if expected_ends.len() == 2 { tied += 1; assert_eq!([expected_ends[0].height, expected_ends[1].height], [1, 2]); }
        let h = (usize::BITS - t.leading_zeros()) as usize;
        assert_eq!(schedule.producer_step_limit(t), if t == 0 { 0 } else { (128 * 128 + 1460 * h + 256) as u128 });
        assert_eq!(schedule.audit_step_limit(t), (196 * h) as u128);
    }
    assert!(tied > 0); assert_eq!(schedule.context(), context); assert_eq!(schedule.failure_bits(), 128);
    println!("set-chain-window-model: {} windows, {release_count} releases, {tied} coincident disclosure ticks", all.len());
}

fn feasible(jobs: &[Job], work: &[usize], budget: usize) -> bool {
    jobs.iter().all(|&window| jobs.iter().zip(work).filter(|(job, _)| contained(**job, window))
        .map(|(_, &amount)| amount).sum::<usize>() <= budget * (window.end - window.begin))
}
fn serve_units(jobs: &[Job], demands: &[usize], budget: usize) -> bool {
    let mut remaining = demands.to_vec();
    for t in jobs.iter().map(|j| j.begin).min().unwrap() + 1..=jobs.iter().map(|j| j.end).max().unwrap() {
        for _ in 0..budget {
            let next = jobs.iter().enumerate().filter(|(i, j)| j.begin < t && remaining[*i] > 0)
                .min_by_key(|(_, j)| (j.end, j.interval.height)).map(|(i, _)| i);
            if let Some(i) = next { remaining[i] -= 1; } else { break; }
        }
        if jobs.iter().zip(&remaining).any(|(j, &left)| j.end == t && left > 0) { return false; }
    }
    remaining.iter().all(|&left| left == 0)
}
fn serve_heights(jobs: &[Job], demands: &[usize], budget: usize) -> bool {
    let mut remaining = demands.to_vec(); let mut order: Vec<_> = (0..jobs.len()).collect();
    order.sort_by_key(|&i| jobs[i].interval.height);
    for t in jobs.iter().map(|j| j.begin).min().unwrap() + 1..=jobs.iter().map(|j| j.end).max().unwrap() {
        let mut available = budget;
        for &i in &order {
            if jobs[i].begin < t && t <= jobs[i].end {
                let used = available.min(remaining[i]); available -= used; remaining[i] -= used;
            }
        }
        if jobs.iter().zip(&remaining).any(|(j, &left)| j.end <= t && left != 0) { return false; }
    }
    remaining.iter().all(|&left| left == 0)
}
#[test]
fn grouped_laminar_demand_matches_two_independent_edf_policies_for_all_finite_assignments() {
    let all = jobs(64); let mut accepted = 0; let mut overloaded = 0; let mut families = 0;
    for (begin, end, max_work, max_budget) in [(6, 7, 6usize, 4usize), (24, 28, 6, 4), (48, 56, 2, 3)] {
        let family: Vec<_> = all.iter().copied().filter(|j| j.begin >= begin && j.end <= end).collect();
        let base = max_work + 1; let assignments = base.pow(family.len() as u32); families += 1;
        for code in 0..assignments {
            let mut remaining_code = code; let demands: Vec<_> = (0..family.len()).map(|_| {
                let d = remaining_code % base; remaining_code /= base; d
            }).collect();
            for budget in 0..=max_budget {
                let expected = feasible(&family, &demands, budget);
                assert_eq!(serve_units(&family, &demands, budget), expected);
                assert_eq!(serve_heights(&family, &demands, budget), expected);
                if expected { accepted += 1; } else { overloaded += 1; }
            }
        }
    }
    // Charging only the larger source interval would incorrectly declare this
    // identical-window overload feasible: both require the same single tick.
    let same: Vec<_> = all.into_iter().filter(|j| j.begin == 6 && j.end == 7).collect();
    assert_eq!(same.len(), 2); assert!(!feasible(&same, &[1, 1], 1));
    assert!(feasible(&same, &[1, 0], 1)); assert!(accepted > 0 && overloaded > 0);
    println!("set-chain-demand-model: {families} families, {accepted} feasible, {overloaded} overloaded, {} assignments", accepted + overloaded);
}

#[test]
fn schedule_geometry_rejects_invalid_intervals_and_fits_native_count_and_parameter_extremes() {
    let context = SetChainContext::new([0x92; 32]); assert!(SetChainSchedule::new(context, 0).is_none());
    for bits in [1u16, 128, u16::MAX] {
        let schedule = SetChainSchedule::new(context, bits).unwrap();
        for i in [Interval { start: 0, height: 0 }, Interval { start: 1, height: 1 },
            Interval { start: usize::MAX - 1, height: 1 }, Interval { start: 0, height: usize::BITS - 1 },
            Interval { start: 0, height: usize::BITS }] { assert!(schedule.window(i).is_none()); }
        for n in [0, 1, 2, 3, 7, 1usize << (usize::BITS - 1), usize::MAX - 2, usize::MAX - 1, usize::MAX] {
            assert!(schedule.producer_step_limit(n) <= usize::MAX as u128);
            assert!(schedule.audit_step_limit(n) <= usize::MAX as u128);
            for i in schedule.prepare_releases(n).into_iter().flatten() { assert_eq!(schedule.window(i).unwrap().prepare_start, n); }
            for i in schedule.disclosures(n).into_iter().flatten() { assert_eq!(schedule.window(i).unwrap().disclosure, n); }
        }
    }
}
