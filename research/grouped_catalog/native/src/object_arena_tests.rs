use super::*;
use std::cell::Cell;
use std::rc::Rc;
use crate::{HashedGroupArchive, RoutingArchive, SourceRecord};

struct OwnedEntry {
    value: usize,
    drops: Rc<Cell<usize>>,
}

impl Drop for OwnedEntry {
    fn drop(&mut self) { self.drops.set(self.drops.get() + 1); }
}

#[test]
fn retained_objects_never_move_or_drop_during_arena_growth() {
    let drops = Rc::new(Cell::new(0));
    let mut arena = ObjectArena::default();
    let mut expected = Vec::new();
    assert_eq!(arena.allocated_heap_bytes(), 0);
    for index in 0..8193 {
        let pointers: Vec<_> = arena.blocks.iter().map(Vec::as_ptr).collect();
        let before = arena.work();
        arena.push(OwnedEntry { value: index * 37, drops: drops.clone() });
        expected.push(index * 37);
        assert_eq!(drops.get(), 0);
        for (block, pointer) in arena.blocks.iter().zip(pointers) { assert_eq!(block.as_ptr(), pointer); }
        let after = arena.work();
        assert_eq!(after.pushed_items - before.pushed_items, 1);
        assert!(after.block_allocations - before.block_allocations <= 1);
        assert!(after.directory_allocations - before.directory_allocations <= 1);
        assert_eq!(after.copied_items, 0);
        assert!(arena.capacity() < 2 * arena.len());
        assert_eq!(arena.allocated_heap_bytes(), arena.capacity() * std::mem::size_of::<OwnedEntry>()
            + usize::BITS as usize * std::mem::size_of::<Vec<OwnedEntry>>());
        for probe in [0, index / 2, index] { assert_eq!(arena[probe].value, expected[probe]); }
        if index % 7 == 0 {
            arena[index / 2].value ^= 19;
            expected[index / 2] ^= 19;
        }
        assert!(arena.get(index + 1).is_none());
    }
    assert!(arena.iter().map(|entry| entry.value).eq(expected));
    assert_eq!(arena.work().block_allocations, 1 + arena.len().ilog2() as usize);
    drop(arena);
    assert_eq!(drops.get(), 8193);
}

struct ClonedEntry {
    value: usize,
    clones: Rc<Cell<usize>>,
    drops: Rc<Cell<usize>>,
}

impl Clone for ClonedEntry {
    fn clone(&self) -> Self {
        self.clones.set(self.clones.get() + 1);
        Self { value: self.value, clones: self.clones.clone(), drops: self.drops.clone() }
    }
}

impl Drop for ClonedEntry {
    fn drop(&mut self) { self.drops.set(self.drops.get() + 1); }
}

#[test]
fn explicit_object_clones_preserve_spare_capacity_and_report_copies() {
    for count in [0, 1, 2, 4, 7, 16, 33, 255, 513] {
        let clones = Rc::new(Cell::new(0));
        let drops = Rc::new(Cell::new(0));
        let original: ObjectArena<_> = (0..count).map(|value|
            ClonedEntry { value, clones: clones.clone(), drops: drops.clone() }).collect();
        let mut copied = original.clone();
        assert_eq!(clones.get(), count);
        assert_eq!(copied.work().copied_items, count);
        assert_eq!(copied.capacity(), original.capacity());
        for value in count..2 * count + 7 {
            let pointers: Vec<_> = copied.blocks.iter().map(Vec::as_ptr).collect();
            copied.push(ClonedEntry { value, clones: clones.clone(), drops: drops.clone() });
            for (block, pointer) in copied.blocks.iter().zip(pointers) { assert_eq!(block.as_ptr(), pointer); }
            assert_eq!(clones.get(), count);
            assert_eq!(drops.get(), 0);
        }
        assert!(original.iter().map(|entry| entry.value).eq(0..count));
        assert!(copied.iter().map(|entry| entry.value).eq(0..2 * count + 7));
        drop(copied);
        assert_eq!(drops.get(), 2 * count + 7);
        drop(original);
        assert_eq!(drops.get(), 3 * count + 7);
    }
}

#[test]
fn zero_sized_objects_and_keys_charge_only_directory_storage() {
    let mut arena = ObjectArena::default();
    for _ in 0..1025 { arena.push(()); }
    assert_eq!(arena.work().pushed_items, 1025);
    assert_eq!(arena.work().block_allocations, 0);
    assert_eq!(arena.work().directory_allocations, 1);
    assert_eq!(arena.allocated_heap_bytes(), usize::BITS as usize * std::mem::size_of::<Vec<()>>());
    assert!(arena.capacity() < 2 * arena.len());
    let copied = arena.clone();
    assert_eq!(copied.work().copied_items, 1025);
    assert_eq!(copied.work().block_allocations, 0);
    assert_eq!(copied.capacity(), arena.capacity());
    let mut archive = RoutingArchive::new();
    for _ in 0..129 { archive.append(()).unwrap(); }
    assert_eq!(archive.source_arena_work().block_allocations, 0);
    assert_eq!(archive.source_key_heap_bytes(), arena.allocated_heap_bytes());
    for height in 0..=7 {
        for interval in 0..129 >> height {
            for rank in 0..1 << height {
                assert_eq!(archive.decode(height, interval, rank).unwrap().position, (interval << height) + rank);
            }
        }
    }
}

#[test]
fn archived_source_accounting_includes_payload_capacity_and_arena_directories() {
    let mut empty_payloads = HashedGroupArchive::new();
    let mut payloads = HashedGroupArchive::new();
    let mut extra_capacity = 0;
    assert_eq!(payloads.source_heap_bytes(), 0);
    assert_eq!(payloads.cached_value_heap_bytes(), 0);
    for position in 0..129 {
        let key = [position as u8 % 11; 32];
        let mut payload = Vec::with_capacity(64 + position % 13);
        payload.resize(position % 13, 7);
        extra_capacity += payload.capacity();
        payloads.append(SourceRecord { key, payload }).unwrap();
        empty_payloads.append(SourceRecord { key, payload: Vec::new() }).unwrap();
        assert_eq!(payloads.source_heap_bytes() - empty_payloads.source_heap_bytes(), extra_capacity);
        assert_eq!(payloads.cached_value_heap_bytes(), empty_payloads.cached_value_heap_bytes());
        let routing = payloads.groups().routing();
        assert_eq!(routing.source_arena_work().pushed_items, position + 1);
        assert_eq!(routing.source_arena_work().copied_items, 0);
        assert!(routing.source_key_capacity() < 2 * (position + 1));
        for height in 1..=routing.len().ilog2() {
            let work = routing.group_arena_work(height).unwrap();
            assert_eq!(work.pushed_items, routing.len() >> height);
            assert_eq!(work.copied_items, 0);
        }
    }
}
