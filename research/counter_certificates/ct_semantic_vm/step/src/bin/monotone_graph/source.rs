use super::{
    cells::{emit, Cut, Rules},
    h,
    index::{hash, Hash},
    original::{catalog_statement, statement, widths, Group, History},
    Input,
};
use std::collections::BTreeSet;

pub fn advance(
    rules: &Rules,
    number: u64,
    old: &Cut,
    policy: &Hash,
    journal: &[u8],
    input: &mut Input<'_>,
    peaks: &mut Vec<(u64, Hash)>,
) -> Cut {
    advance_to(
        rules,
        number,
        old,
        rules.initial,
        policy,
        journal,
        input,
        peaks,
    )
}

pub fn advance_to(
    rules: &Rules,
    number: u64,
    old: &Cut,
    next_vm: Hash,
    policy: &Hash,
    journal: &[u8],
    input: &mut Input<'_>,
    peaks: &mut Vec<(u64, Hash)>,
) -> Cut {
    advance_with(
        rules,
        number,
        old,
        next_vm,
        policy,
        journal,
        input,
        peaks,
        &mut |_, _, _| {},
    )
}

pub fn advance_with(
    rules: &Rules,
    number: u64,
    old: &Cut,
    next_vm: Hash,
    policy: &Hash,
    journal: &[u8],
    input: &mut Input<'_>,
    peaks: &mut Vec<(u64, Hash)>,
    event: &mut impl FnMut(Hash, u64, Hash),
) -> Cut {
    advance_format(
        rules, number, old, next_vm, policy, journal, input, peaks, false, event,
    )
}

pub fn advance_format(
    rules: &Rules,
    number: u64,
    old: &Cut,
    next_vm: Hash,
    policy: &Hash,
    journal: &[u8],
    input: &mut Input<'_>,
    peaks: &mut Vec<(u64, Hash)>,
    grouped: bool,
    event: &mut impl FnMut(Hash, u64, Hash),
) -> Cut {
    let tree_catalog = match &journal[..8] {
        b"CPSRC001" => false,
        b"CPSRC002" => true,
        _ => panic!("unknown source journal"),
    };
    assert_eq!(&journal[8..40], policy);
    let base = u64::from_be_bytes(journal[40..48].try_into().unwrap());
    let count = u64::from_be_bytes(journal[48..56].try_into().unwrap());
    assert!(base == old.size && (1..=1 << 20).contains(&count));
    let end = base.checked_add(count).unwrap();
    let mut roots = Vec::new();
    let sizes = widths(base, count);
    assert_eq!(input.u32() as usize, sizes.len());
    for mut width in sizes {
        let mut digest = input.hash();
        roots.push(digest);
        while peaks.last().is_some_and(|(w, _)| *w == width) {
            let (_, left) = peaks.pop().unwrap();
            digest = h(&[1], &[&left, &digest]);
            width = width.checked_mul(2).unwrap();
        }
        assert!(peaks.last().is_none_or(|(w, _)| *w > width));
        peaks.push((width, digest));
    }
    let mut sequence = peaks.iter().rev().map(|(_, d)| *d);
    let raw = sequence
        .next()
        .map(|last| sequence.fold(last, |right, left| h(&[1], &[&left, &right])))
        .unwrap();
    let mut cut = Cut {
        size: end,
        events: old.events,
        rows: 0,
        raw,
        vm: next_vm,
        journal: hash(journal),
        tape: [0; 32],
    };
    let mut tape = rules.seed(number, old, &cut);
    let mut groups = Vec::new();
    let mut seen = BTreeSet::new();
    let group_count = input.u32();
    assert_eq!(
        group_count,
        u32::from_be_bytes(journal[56..60].try_into().unwrap())
    );
    for _ in 0..group_count {
        let key = input.hash();
        assert!(seen.insert(key));
        if grouped {
            let child = History {
                first: input.u64(),
                last: input.u64(),
                count: input.u64(),
                root: input.hash(),
            };
            child.check();
            assert!(base <= child.first && child.last < end);
            let mut full = Vec::with_capacity(56);
            child.full(&mut full);
            let leaf = h(&[0], &[&full]);
            event(key, child.first, leaf);
            tape = emit(&tape, &key, child.first, &leaf);
            groups.push((key, child));
            cut.events = cut.events.checked_add(1).unwrap();
            continue;
        }
        let len = input.u32();
        assert!(len > 0 && u64::from(len) <= count);
        let mut history = Group::default();
        for _ in 0..len {
            let pos = input.u64();
            let value = input.hash();
            assert!(base <= pos && pos < end);
            history.push(History::atom(pos, value));
            event(key, pos, value);
            tape = emit(&tape, &key, pos, &value);
        }
        groups.push((key, history.root()));
        cut.events = cut.events.checked_add(u64::from(len)).unwrap();
    }
    let expected = if tree_catalog {
        catalog_statement(*policy, base, count, &roots, &groups, true)
    } else {
        statement(*policy, base, count, &roots, &groups)
    };
    assert_eq!(expected, journal);
    cut.tape = h(b"MGclose1", &[&tape]);
    cut
}
