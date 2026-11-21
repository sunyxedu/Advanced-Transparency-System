use super::cells::{Body, Cut, Rules};
use super::{claims, h, source, wire, Input};
use risc0_zkvm::{guest::env, sha::Digest};
#[path = "../../../../checkpoint_carry.rs"]
mod carry;

pub fn verify(data: &[u8]) -> Vec<u8> {
    verify_with(data, |_, _, _| {}, |_| {})
}

pub fn verify_with(
    data: &[u8],
    mut event: impl FnMut(wire::Hash, u64, wire::Hash),
    mut publish: impl FnMut(&Cut),
) -> Vec<u8> {
    let mut input = Input(data);
    let grouped = match input.take(8) {
        b"MGsegin1" => false,
        b"BGsegin1" => true,
        _ => panic!("unknown original source interval"),
    };
    let mode = input.byte();
    let (bits, scope, policy, initial, image) = input.profile();
    wire::source_initial(mode, initial, image);
    let rules = Rules::new(scope, initial, bits);
    let start = input.u64();
    let Some(Body::Cut(old)) = Body::parse(input.take(153)) else {
        panic!("missing initial source state")
    };
    assert_eq!(old.rows, 0);
    if start == 0 {
        assert_eq!(
            old,
            Cut {
                rows: 0,
                ..rules.genesis()
            }
        );
    }
    let mut peaks = Vec::new();
    for bit in (0..64).rev() {
        let width = 1u64 << bit;
        if old.size & width != 0 {
            peaks.push((width, input.hash()));
        }
    }
    let mut received = peaks.iter().rev().map(|(_, digest)| *digest);
    let previous_raw = received
        .next()
        .map(|last| received.fold(last, |r, l| h(&[1], &[&l, &r])))
        .unwrap_or_else(|| wire::hash(&[]));
    assert_eq!(previous_raw, old.raw);
    let count = input.u32();
    let end = start.checked_add(u64::from(count)).unwrap();
    assert!(count > 0 && end < rules.stride);
    let mut current = old.clone();
    for no in start + 1..=end {
        let j = input.take(124);
        let next = if mode == 0 {
            env::verify(image, j).unwrap();
            initial
        } else if mode == 1 {
            let post = input.hash();
            assert_ne!(post, [0; 32]);
            let claim = claims::paused(Digest::from(current.vm), Digest::from(post), j);
            env::verify_integrity(&claim).unwrap();
            post
        } else {
            assert_eq!(&j[..8], b"CPSRC001");
            carry::add(current.vm, j.try_into().unwrap(), wire::hash)
        };
        current = source::advance_format(
            &rules, no, &current, next, &policy, j, &mut input, &mut peaks, grouped, &mut event,
        );
        publish(&current);
    }
    input.done();
    if mode == 2 {
        let summary = carry::journal(
            policy,
            current.size,
            u32::try_from(end).unwrap(),
            current.vm,
        );
        env::verify(image, &summary[..]).unwrap();
    }
    let mut journal = if grouped { b"BGsrc001" } else { b"MGsrc001" }.to_vec();
    journal.extend_from_slice(&[mode, bits]);
    journal.extend_from_slice(&scope);
    journal.extend_from_slice(&start.to_be_bytes());
    journal.extend_from_slice(&end.to_be_bytes());
    journal.extend(old.wire());
    journal.extend(current.wire());
    journal
}

#[allow(dead_code)]
pub fn collected(
    data: &[u8],
    mode: u8,
    bits: u8,
    scope: wire::Hash,
    index: u64,
    old: &Cut,
    rules: &Rules,
) -> (Vec<(wire::Hash, u64, wire::Hash)>, Vec<Cut>) {
    collected_kind(data, mode, bits, scope, index, old, rules, false)
}

pub fn collected_kind(
    data: &[u8],
    mode: u8,
    bits: u8,
    scope: wire::Hash,
    index: u64,
    old: &Cut,
    rules: &Rules,
    grouped: bool,
) -> (Vec<(wire::Hash, u64, wire::Hash)>, Vec<Cut>) {
    let mut events = Vec::new();
    let mut cuts = Vec::new();
    let raw = verify_with(
        data,
        |k, pos, v| events.push((k, pos, v)),
        |cut| cuts.push(cut.clone()),
    );
    let last = index.checked_add(cuts.len() as u64).unwrap();
    assert!(index < last && last < rules.stride);
    let mut expected = if grouped { b"BGsrc001" } else { b"MGsrc001" }.to_vec();
    expected.extend([mode, bits]);
    expected.extend(scope);
    expected.extend(index.to_be_bytes());
    expected.extend(last.to_be_bytes());
    expected.extend(
        Cut {
            rows: 0,
            ..old.clone()
        }
        .wire(),
    );
    expected.extend(cuts.last().unwrap().wire());
    assert_eq!(raw, expected);
    (events, cuts)
}
