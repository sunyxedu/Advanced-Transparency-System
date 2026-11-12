#!/usr/bin/env python3
"""Exact Patricia archive diagnostic; not an OPTIKS implementation or benchmark.

Checks coalesced immutable-node allocation against independently rebuilt tries,
shared update witnesses, and original-root queries after manager detachment.
SHA-256 is used to detect arithmetic/encoding mistakes, not to claim a concrete
security level. No VRF, signature, raw-log correspondence or durable storage is
implemented. Run with Python 3.10+: python3 research/audit_witness_archive/check.py
"""

from dataclasses import dataclass, replace
from fractions import Fraction
from hashlib import sha256
from itertools import combinations, permutations
from math import comb
import json
import random


Label = tuple[int, int]  # Zero-padded prefix, prefix length.


@dataclass(frozen=True)
class Atom:
    label: Label
    digest: bytes


@dataclass(frozen=True, eq=False)
class Node:
    atom: Atom
    born: int
    value: bytes | None = None
    left: "Node | None" = None
    right: "Node | None" = None


@dataclass(frozen=True)
class Record:
    atom: Atom
    born: int
    value: bytes | None
    left: int | None
    right: int | None


@dataclass(frozen=True)
class Terminal:
    atom: Atom
    value: bytes | None = None
    born: int | None = None


@dataclass(frozen=True)
class Proof:
    terminal: Terminal | None
    path: tuple[tuple[int, Atom], ...] = ()  # Root to terminal, selected side.


@dataclass(frozen=True)
class UpdateAtom:
    atom: Atom
    value: bytes | None = None
    born: int | None = None


def label_bytes(label, width):
    prefix, length = label
    if not 0 <= length <= width or not 0 <= prefix < 1 << width:
        raise ValueError("invalid label")
    if prefix & ((1 << (width - length)) - 1):
        raise ValueError("nonzero prefix padding")
    return length.to_bytes(2, "big") + prefix.to_bytes((width + 7) // 8, "big")


def atom_bytes(atom, width):
    if not isinstance(atom.digest, bytes) or len(atom.digest) != 32:
        raise ValueError("invalid digest")
    return label_bytes(atom.label, width) + atom.digest


def covers(label, key, width):
    return (key >> (width - label[1])) == (label[0] >> (width - label[1]))


def leaf_atom(key, value, born, width):
    label = (key, width)
    body = label_bytes(label, width) + born.to_bytes(8, "big")
    body += len(value).to_bytes(8, "big") + value
    return Atom(label, sha256(b"leaf\0" + body).digest())


def parent_atom(left, right, width):
    atom_bytes(left, width)
    atom_bytes(right, width)
    depth = width - (left.label[0] ^ right.label[0]).bit_length()
    if left.label[0] >= right.label[0] or depth >= min(left.label[1], right.label[1]):
        raise ValueError("children must be ordered and prefix-disjoint")
    prefix = (left.label[0] >> (width - depth)) << (width - depth)
    digest = sha256(b"branch\0" + atom_bytes(left, width) + atom_bytes(right, width)).digest()
    return Atom((prefix, depth), digest)


def root_commitment(atom, width):
    header = width.to_bytes(2, "big")
    return sha256(b"empty\0" + header if atom is None
                  else b"root\0" + header + atom_bytes(atom, width)).digest()


def branch(left, right, born, width):
    return Node(parent_atom(left.atom, right.atom, width), born, left=left, right=right)


def insert(node, key, value, born, width):
    if node is None:
        return Node(leaf_atom(key, value, born, width), born, value)
    prefix, depth = node.atom.label
    common = min(depth, width - (prefix ^ key).bit_length())
    if common < depth:
        leaf = Node(leaf_atom(key, value, born, width), born, value)
        if (key >> (width - common - 1)) & 1:
            return branch(node, leaf, born, width)
        return branch(leaf, node, born, width)
    if node.value is not None:
        raise ValueError("duplicate label")
    if (key >> (width - depth - 1)) & 1:
        return branch(node.left, insert(node.right, key, value, born, width), born, width)
    return branch(insert(node.left, key, value, born, width), node.right, born, width)


class Manager:
    def __init__(self, width):
        self.width = width
        self.root = None
        self.epoch = 0
        self.records = []
        self.handles = {}

    def freeze(self, node):
        if node is None:
            return None
        if node.born < self.epoch:
            return self.handles[node]
        left, right = self.freeze(node.left), self.freeze(node.right)
        handle = len(self.records)
        self.records.append(Record(node.atom, node.born, node.value, left, right))
        self.handles[node] = handle
        return handle

    def append_batch(self, batch):
        self.epoch += 1
        for key, value in batch:
            self.root = insert(self.root, key, value, self.epoch, self.width)
        before = len(self.records)
        handle = self.freeze(self.root)
        return handle, len(self.records) - before


def oracle_tree(items, width):
    """Independent reconstruction from all sorted leaves; never calls insert."""
    if not items:
        return None
    if len(items) == 1:
        key, value, epoch = items[0]
        return Node(leaf_atom(key, value, epoch, width), epoch, value)
    depth = width - (items[0][0] ^ items[-1][0]).bit_length()
    split = next(i for i, item in enumerate(items) if (item[0] >> (width - depth - 1)) & 1)
    left = oracle_tree(items[:split], width)
    right = oracle_tree(items[split:], width)
    return branch(left, right, 0, width)


def oracle_frontier(node, new_keys, width):
    if node is None:
        return 0
    if not any(covers(node.atom.label, key, width) for key in new_keys):
        return 1
    if node.value is not None:
        return 0
    return oracle_frontier(node.left, new_keys, width) + oracle_frontier(node.right, new_keys, width)


def prove(records, handle, key, width):
    path = []
    while handle is not None:
        node = records[handle]
        if not covers(node.atom.label, key, width):
            return None, Proof(Terminal(node.atom), tuple(path))
        if node.value is not None:
            return node.value, Proof(Terminal(node.atom, node.value, node.born), tuple(path))
        side = (key >> (width - node.atom.label[1] - 1)) & 1
        selected, sibling = (node.right, node.left) if side else (node.left, node.right)
        path.append((side, records[sibling].atom))
        handle = selected
    return None, Proof(None)


def verify(proof, key, claimed_value, expected_root, width):
    try:
        if not 0 <= key < 1 << width:
            return False
        terminal = proof.terminal
        if terminal is None:
            return claimed_value is None and not proof.path and expected_root == root_commitment(None, width)
        current = terminal.atom
        atom_bytes(current, width)
        if claimed_value is None:
            if covers(current.label, key, width) or terminal.value is not None or terminal.born is not None:
                return False
        elif (current.label != (key, width) or terminal.value != claimed_value
              or terminal.born is None or terminal.born < 1
              or current != leaf_atom(key, claimed_value, terminal.born, width)):
            return False
        for side, sibling in reversed(proof.path):
            if side not in (0, 1):
                return False
            parent = parent_atom(sibling, current, width) if side else parent_atom(current, sibling, width)
            if not covers(parent.label, key, width):
                return False
            if ((key >> (width - parent.label[1] - 1)) & 1) != side:
                return False
            current = parent
        return root_commitment(current, width) == expected_root
    except (ValueError, TypeError, AttributeError, OverflowError):
        return False


def shared_witness(records, handle, epoch):
    out = []
    stack = [] if handle is None else [handle]
    while stack:
        node = records[stack.pop()]
        if node.born < epoch:
            out.append(UpdateAtom(node.atom))
        elif node.value is not None:
            out.append(UpdateAtom(node.atom, node.value, node.born))
        else:
            stack.extend((node.right, node.left))
    return out


def fold_atoms(atoms, width):
    """Independent canonical fold of an ordered, prefix-disjoint witness."""
    if not atoms:
        return None
    if len(atoms) == 1:
        atom_bytes(atoms[0], width)
        return atoms[0]
    depth = width - (atoms[0].label[0] ^ atoms[-1].label[0]).bit_length()
    if depth >= min(atom.label[1] for atom in atoms):
        raise ValueError("overlapping witness labels")
    split = next(i for i, atom in enumerate(atoms) if (atom.label[0] >> (width - depth - 1)) & 1)
    if split == 0:
        raise ValueError("invalid split")
    return parent_atom(fold_atoms(atoms[:split], width), fold_atoms(atoms[split:], width), width)


def verify_update(witness, epoch, old_root, new_root, width):
    try:
        labels = [item.atom.label[0] for item in witness]
        if any(a >= b for a, b in zip(labels, labels[1:])):
            return False
        old_atoms = []
        for item in witness:
            if item.value is None:
                if item.born is not None:
                    return False
                old_atoms.append(item.atom)
            elif (item.born != epoch or item.atom.label[1] != width
                  or item.atom != leaf_atom(item.atom.label[0], item.value, epoch, width)):
                return False
        return (root_commitment(fold_atoms(old_atoms, width), width) == old_root
                and root_commitment(fold_atoms([item.atom for item in witness], width), width) == new_root)
    except (ValueError, TypeError, AttributeError, OverflowError, StopIteration):
        return False


def changed_digest(atom):
    return replace(atom, digest=bytes([atom.digest[0] ^ 1]) + atom.digest[1:])


def changed_label(atom, width):
    prefix, length = atom.label
    label = (prefix ^ (1 << (width - 1)), length) if length else (0, 1)
    return replace(atom, label=label)


def run_history(width, batches, stats, expected_nodes=None):
    manager = Manager(width)
    values = {}
    checkpoints = [(None, root_commitment(None, width), {})]
    for keys in batches:
        epoch = manager.epoch + 1
        batch = [(key, b"value:" + key.to_bytes(2, "big") + epoch.to_bytes(4, "big")) for key in keys]
        old_root = checkpoints[-1][1]
        for key, value in batch:
            assert key not in values
            values[key] = (value, epoch)
        handle, allocated = manager.append_batch(batch)
        rebuilt = oracle_tree([(key, *values[key]) for key in sorted(values)], width)
        expected_root = root_commitment(None if rebuilt is None else rebuilt.atom, width)
        actual_root = root_commitment(None if handle is None else manager.records[handle].atom, width)
        assert actual_root == expected_root
        frontier = oracle_frontier(rebuilt, set(keys), width) if keys else 0
        assert allocated == (2 * len(keys) + frontier - 1 if keys else 0)
        witness = shared_witness(manager.records, handle, epoch)
        if keys:
            assert len(witness) == len(keys) + frontier
        assert verify_update(witness, epoch, old_root, actual_root, width)
        wrong_old = bytes([old_root[0] ^ 1]) + old_root[1:]
        wrong_new = bytes([actual_root[0] ^ 1]) + actual_root[1:]
        assert not verify_update(witness, epoch, wrong_old, actual_root, width)
        assert not verify_update(witness, epoch, old_root, wrong_new, width)
        stats["rejected_update_pins"] += 2
        stats["rejected_mutations"] += 2
        if witness:
            bad = [replace(witness[0], atom=changed_digest(witness[0].atom)), *witness[1:]]
            assert not verify_update(bad, epoch, old_root, actual_root, width)
            stats["rejected_mutations"] += 1
        checkpoints.append((handle, actual_root, {key: value for key, (value, _) in values.items()}))
        stats["epochs"] += 1
        stats["inserted_leaves"] += len(keys)
        stats["frontier_records"] += frontier
    if expected_nodes is not None:
        assert len(manager.records) == expected_nodes
        stats["exact_bit_reversal_histories"] += 1
    # All following queries have only immutable archive records and old pins.
    records = tuple(manager.records)
    stats["retained_nodes"] += len(records)
    del manager
    for handle, commitment, expected_values in checkpoints:
        wrong_pin = next(pin for _, pin, _ in checkpoints if pin != commitment)
        for key in range(1 << width):
            value, proof = prove(records, handle, key, width)
            assert value == expected_values.get(key)
            assert verify(proof, key, value, commitment, width)
            assert not verify(proof, key, value, wrong_pin, width)
            stats["rejected_query_pins"] += 1
            stats["rejected_mutations"] += 1
            stats["old_membership" if value is not None else "old_absence"] += 1
            if value is not None:
                bad_value = value + b"changed"
                bad = replace(proof, terminal=replace(proof.terminal, value=bad_value))
                assert not verify(bad, key, bad_value, commitment, width)
                assert not verify(proof, key, None, commitment, width)
                assert not verify(proof, key ^ 1, value, commitment, width)
                stats["rejected_mutations"] += 3
            if proof.terminal is not None:
                bad = replace(proof, terminal=replace(proof.terminal, atom=changed_digest(proof.terminal.atom)))
                assert not verify(bad, key, value, commitment, width)
                bad = replace(proof, terminal=replace(proof.terminal, atom=changed_label(proof.terminal.atom, width)))
                assert not verify(bad, key, value, commitment, width)
                stats["rejected_terminal_labels"] += 1
                stats["rejected_mutations"] += 2
            if proof.path:
                side, sibling = proof.path[0]
                bad = replace(proof, path=((side, changed_digest(sibling)), *proof.path[1:]))
                assert not verify(bad, key, value, commitment, width)
                stats["rejected_mutations"] += 1
        stats["original_checkpoints"] += 1
    stats["histories"] += 1


def expected_frontier_check(stats):
    # XOR symmetry lets us fix the newly inserted label to zero.
    for width in range(1, 5):
        universe = 1 << width
        for count in range(universe):
            total = 0
            samples = 0
            for subset in combinations(range(1, universe), count):
                tree = oracle_tree([(key, b"x", 1) for key in [0, *subset]], width)
                depth = 0
                while tree.value is None:
                    tree = tree.left  # Label zero is the leftmost leaf.
                    depth += 1
                total += depth
                samples += 1
            formula = sum((1 - Fraction(comb(universe - 1 - (universe >> (d + 1)), count),
                                        comb(universe - 1, count))) for d in range(width))
            assert Fraction(total, samples) == formula
            stats["uniform_subset_cases"] += samples
            stats["uniform_expectation_identities"] += 1


def main():
    stats = dict.fromkeys(("histories", "epochs", "inserted_leaves", "frontier_records", "retained_nodes",
                           "original_checkpoints", "old_membership", "old_absence", "rejected_mutations",
                           "rejected_query_pins", "rejected_update_pins", "rejected_terminal_labels",
                           "exact_bit_reversal_histories", "uniform_subset_cases", "uniform_expectation_identities"), 0)
    # All permutations and all consecutive batch partitions of four labels.
    for order in permutations(range(4)):
        for mask in range(8):
            batches, pending = [[]], []
            for i, key in enumerate(order):
                pending.append(key)
                if i == 3 or (mask >> i) & 1:
                    batches.extend((pending, []))
                    pending = []
            run_history(2, batches, stats)
    for width in (3, 4, 6, 8):
        n = 1 << width
        reverse = [int(f"{i:0{width}b}"[::-1], 2) for i in range(n)]
        shuffled = list(range(n))
        random.Random(1909 + width).shuffle(shuffled)
        extremes = [x for i in range(n // 2) for x in (i, n - 1 - i)]
        for order in (reverse, list(range(n)), shuffled, extremes):
            run_history(width, [[key] for key in order], stats,
                        n * width + 1 if order == reverse else None)
            batches, at = [[]], 0
            while at < n:
                for size in (2, 5, 1, 8):
                    if at >= n:
                        break
                    batches.append(order[at:at + size])
                    at += size
            batches.append([])
            run_history(width, batches, stats)
            run_history(width, [[], order, []], stats)
    expected_frontier_check(stats)
    print(json.dumps({"status": "passed", "scope": "finite algebraic/archive correctness; no timing or cryptographic-security claim", **stats}, indent=2))


if __name__ == "__main__":
    main()
