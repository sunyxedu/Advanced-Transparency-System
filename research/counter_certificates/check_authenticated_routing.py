#!/usr/bin/env python3
"""Authenticate deterministic compressed-trie routing over selector pages.

The trie builder and significant-bit gather are explicit correctness ORACLES.
This is NOT constant-time dynamic fusion compression, a balanced log backend,
or a performance experiment. It checks the two-read routing semantics from
Patrascu--Thorup (2014), with real historical Myers-page authentication, and
the distinction between certified-root and arbitrary-root lookup binding.
"""

import argparse
from dataclasses import dataclass, replace
import hashlib
import itertools
import json
from pathlib import Path
import struct

from check_myers_page_authentication import (
    Archive, Context, Ledger, Metadata, Version, decode, hash_cell,
    selected, verify_field,
)
from check_selector_tree import Index, Leaf, QueryProof, verify as verify_certified


CAPACITY = 4
KEY_BITS = 16


class Invalid(Exception):
    pass


@dataclass(frozen=True)
class Control:
    count: int
    positions: tuple
    branch: int
    free: int
    index: int

    def encode(self):
        assert len(self.positions) < CAPACITY
        return (bytes([self.count, len(self.positions), KEY_BITS, 0])
                +struct.pack('>III', self.branch, self.free, self.index)
                +bytes(self.positions)+bytes(4-len(self.positions))+bytes(12))

    @classmethod
    def decode(cls, body):
        if len(body) != 32 or body[2:4] != bytes([KEY_BITS, 0]) or body[20:] != bytes(12):
            raise Invalid('control encoding')
        count, n = body[0:2]
        if not 1 <= count <= CAPACITY or n >= CAPACITY:
            raise Invalid('control counts')
        if body[16+n:20] != bytes(4-n):
            raise Invalid('position padding')
        positions = tuple(body[16:16+n])
        if any(p >= KEY_BITS for p in positions):
            raise Invalid('position range')
        branch, free, index = struct.unpack('>III', body[4:16])
        if branch >> (CAPACITY*(CAPACITY+1)) or free >> (CAPACITY*(CAPACITY+1)):
            raise Invalid('matrix width')
        return cls(count, positions, branch, free, index)

    def slot(self, row):
        if not 0 <= row < self.count:
            raise Invalid('row range')
        return (self.index >> (2*row)) & 3

    def match(self, key):
        # ORACLE boundary: this loop replaces the paper's constant-word
        # dynamic perfect compression; no CPU complexity is inferred here.
        sketch = sum(((key >> bit) & 1) << i for i, bit in enumerate(self.positions))
        lane = CAPACITY+1
        low = sum(1 << (row*lane) for row in range(CAPACITY))
        guard = low << CAPACITY
        data = low*((1 << CAPACITY)-1)
        repeated = sketch*low
        differences = (repeated ^ self.branch) & ~self.free & data
        nonzero = ((differences | guard)-low) & guard
        matches = (guard ^ nonzero) & ((1 << (self.count*lane))-1)
        if not matches:
            raise Invalid('no compressed match')
        # Multiple malformed matches have one specified outcome, not a
        # prover-selected branch. Python bit_length is not a CPU benchmark.
        first = matches & -matches
        return (first.bit_length()-1)//lane


def build_control(keys):
    """Independent recursive-trie builder, not dynamic fusion updates."""
    assert 1 <= len(keys) <= CAPACITY and len(set(keys)) == len(keys)
    order = sorted(range(len(keys)), key=keys.__getitem__)
    care = {slot: set() for slot in order}

    def visit(slots):
        if len(slots) <= 1:
            return
        bit = (keys[slots[0]] ^ keys[slots[-1]]).bit_length()-1
        for slot in slots:
            care[slot].add(bit)
        visit([slot for slot in slots if (keys[slot] >> bit) & 1 == 0])
        visit([slot for slot in slots if (keys[slot] >> bit) & 1 == 1])

    visit(order)
    positions = tuple(sorted(set().union(*care.values())))
    branch = free = index = 0
    for row, slot in enumerate(order):
        index |= slot << (2*row)
        for col, bit in enumerate(positions):
            location = row*(CAPACITY+1)+col
            if bit not in care[slot]:
                free |= 1 << location
            else:
                branch |= ((keys[slot] >> bit) & 1) << location
    return Control(len(keys), positions, branch, free, index)


def unpack(value):
    key, payload = value >> 32, value & ((1 << 32)-1)
    if key >= 1 << KEY_BITS:
        raise Invalid('full key range')
    return key, payload


def run_query(control, key, fetch):
    if not 0 <= key < 1 << KEY_BITS:
        raise Invalid('query range')
    cache = {}

    def get(row):
        slot = control.slot(row)
        if slot not in cache:
            cache[slot] = unpack(fetch(slot))
        return cache[slot]

    row = control.match(key)
    candidate, _ = get(row)
    if candidate != key:
        bit = (candidate ^ key).bit_length()-1
        low = (1 << bit)-1
        row = control.match(key & ~low)-1 if key < candidate else control.match(key | low)
    if row == -1:
        return None
    found, value = get(row)
    return value if found == key else None


@dataclass(frozen=True)
class Proof:
    header_body: bytes
    fields: tuple
    answer: object


class Page:
    def __init__(self, page_id, keys, values, control=None):
        self.ledger = Ledger()
        self.archive = Archive(Context(37, page_id, CAPACITY), self.ledger)
        self.control = build_control(keys) if control is None else control
        self.version_number = 1
        self.selectors = sum(j << (3*j) for j in range(CAPACITY))
        for slot in range(CAPACITY):
            value = (keys[slot] << 32) | values[slot] if slot < len(keys) else 0
            meta = self.meta() if slot == CAPACITY-1 else Metadata()
            self.archive.append(slot, value, meta)
        self.versions = [self.version()]

    def meta(self):
        return Metadata(1, self.version_number, self.selectors, self.control.encode())

    def version(self):
        return Version(self.archive.context, len(self.archive.cells)-1,
                       self.version_number, self.archive.hashes[-1])

    def update_value(self, slot, value):
        old = self.archive.cells[selected(self.selectors, CAPACITY, slot)+1].value
        key, _ = unpack(old)
        ordinal = len(self.archive.cells)-1
        assert ordinal < 2*CAPACITY
        self.selectors = (self.selectors & ~(7 << (3*slot))) | (ordinal << (3*slot))
        self.version_number += 1
        self.archive.append(slot, (key << 32) | value, self.meta())
        self.versions.append(self.version())

    def field_proof(self, version, slot):
        head = self.archive.cells[version.prefix]
        ordinal = selected(head.metadata.selectors, CAPACITY, slot)
        return self.archive.prove(version.prefix, ordinal)

    def prove(self, version, key):
        head = self.archive.cells[version.prefix]
        control = Control.decode(head.metadata.extra)
        proofs = []

        def fetch(slot):
            path = self.field_proof(version, slot)
            proofs.append(path)
            return decode(path[-1]).value

        answer = run_query(control, key, fetch)
        assert len(proofs) <= 2
        return Proof(head.encode(), tuple(proofs), answer)


def verify(version, key, proof):
    if (version.context.capacity != CAPACITY or not CAPACITY <= version.prefix <= 2*CAPACITY
            or not isinstance(proof.header_body, bytes) or len(proof.fields) > 2):
        return False, None
    head = decode(proof.header_body)
    if (head is None or head.context != version.context or head.length != version.prefix
            or head.metadata.complete != 1 or head.metadata.version != version.number
            or hash_cell(proof.header_body) != version.hashed):
        return False, None
    consumed = 0
    try:
        control = Control.decode(head.metadata.extra)

        def fetch(slot):
            nonlocal consumed
            if consumed >= len(proof.fields):
                raise Invalid('missing field')
            path = proof.fields[consumed]
            consumed += 1
            if not path or path[0] != proof.header_body:
                raise Invalid('different page header')
            end = decode(path[-1])
            if end is None or not verify_field(version, slot, end.value, path):
                raise Invalid('selected-field proof')
            return end.value

        answer = run_query(control, key, fetch)
        if consumed != len(proof.fields) or proof.answer != answer:
            return False, None
        return True, answer
    except (Invalid, ValueError, OverflowError, struct.error):
        return False, None


def old_scope_example():
    tree = Index(4)
    # Deliberately bypass the honest constructor invariant. No certificate
    # attests this state; it is not a forgery against the certified interface.
    tree._rebase(tree.root, 0, 1 << 32, 2, [Leaf(7, 101), Leaf(7, 202)])
    h = tree.headers[tree.root.hid]
    answers = []
    for rank in (0, 1):
        accepted, value = verify_certified(h.hashed, 7, QueryProof((), (tree._open(h, rank),)))
        assert accepted
        answers.append(value)
    assert answers == [101, 202]
    return dict(scope='uncertified deliberately malformed duplicate-key leaf',
                same_root_accepted_values=answers, certified_interface_forged=False)


def honest_cases():
    tested = field_reads = max_fields = wrong_claims = 0
    page_id = 0
    for count in range(1, CAPACITY+1):
        for tail in itertools.combinations(range(1, 8), count-1):
            for keys in itertools.permutations((0,)+tail):
                page_id += 1
                values = [key*7+3 for key in keys]
                page = Page(page_id, keys, values)
                old, expected_old = page.versions[0], dict(zip(keys, values))
                page.update_value(0, values[0]+1000)
                values[0] += 1000
                for version, expected in [(old, expected_old), (page.versions[-1], dict(zip(keys, values)))]:
                    for query in list(range(16))+[65535]:
                        proof = page.prove(version, query)
                        assert verify(version, query, proof) == (True, expected.get(query))
                        tested += 1
                        field_reads += len(proof.fields)
                        max_fields = max(max_fields, len(proof.fields))
                        wrong = 99999 if proof.answer is None else proof.answer+1
                        assert verify(version, query, replace(proof, answer=wrong)) == (False, None)
                        wrong_claims += 1
    return dict(key_layouts=page_id, historical_queries=tested, selected_field_reads=field_reads,
                max_selected_field_reads=max_fields, wrong_claim_rejections=wrong_claims)


def malformed_cases():
    keys, values = [0, 3, 7, 12], [101, 102, 103, 104]
    control = build_control(keys)
    lane_low = sum(1 << (i*(CAPACITY+1)) for i in range(CAPACITY))
    variants = [
        (keys, control),
        ([7, 7, 7, 12], control),
        (keys, replace(control, index=0)),
        (keys, replace(control, branch=0, free=((1 << len(control.positions))-1)*lane_low)),
        (keys, replace(control, positions=tuple(reversed(control.positions)))),
        ([7, 7, 7, 7], replace(control, branch=0, free=((1 << len(control.positions))-1)*lane_low)),
    ]
    trials = accepted = queries = 0
    max_answers = 0
    for case, (fields, ctl) in enumerate(variants):
        page = Page(100000+case, fields, values, ctl)
        version = page.versions[0]
        body = page.archive.cells[version.prefix].encode()
        openings = [page.field_proof(version, slot) for slot in range(CAPACITY)]
        streams = [()] + [(x,) for x in openings] + list(itertools.product(openings, repeat=2))
        for key in range(16):
            answers = set()
            for stream in streams:
                for claim in [None]+values+[999]:
                    ok, answer = verify(version, key, Proof(body, stream, claim))
                    trials += 1
                    if ok:
                        accepted += 1
                        answers.add(answer)
            assert len(answers) <= 1
            max_answers = max(max_answers, len(answers))
            queries += 1
    return dict(roots=len(variants), queries=queries, genuine_opening_stream_trials=trials,
                accepted_transcripts=accepted, max_distinct_accepted_outputs=max_answers)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    result = dict(scope='authenticated two-read routing semantics; trie builder/bit gather are oracles; no timings',
                  source_sha256={name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                                 for name in ['check_authenticated_routing.py', 'check_myers_page_authentication.py',
                                              'check_selector_tree.py', 'check_skew_page_authentication.py']},
                  old_scope=old_scope_example(), honest=honest_cases(), malformed=malformed_cases())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ['old_scope', 'honest', 'malformed']}))


if __name__ == '__main__':
    main()
