#!/usr/bin/env python3
"""Distinct supersession tokens can concentrate in a public-routing gadget.

This checks a cost counterexample using the existing own-raw projection and
the first two recursive levels of the IP gadget's flush schedule. It is not
a full gadget, an authenticated checkpoint, a hash-independence experiment,
a cryptographic forgery, or a performance benchmark.
"""
import argparse
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path

import check_selective_raw as raw


@dataclass(frozen=True)
class Token:
    kind: str
    value: int

    def encode(self):
        assert self.kind in ('Seen', 'Spent') and self.value >= 0
        size = 32 if self.kind == 'Seen' else 8
        return (b'S' if self.kind == 'Seen' else b'X') + self.value.to_bytes(size, 'big')


class ProjectOnlyReplay(raw.Replay):
    """Run the committed raw transition code, without its selective index.

    Repair and marker rows still enter the actual row chronicle. Only real-key
    Events emit Seen/Spent tokens. This object cannot certify a checkpoint.
    """
    def __init__(self, suite):
        self.tokens, self.unique, self.last_event = [], set(), {}
        super().__init__(suite, lambda blob: [blob])
        del self.index  # The base constructor's empty index was never updated.

    def install(self, row):
        self.rows.append_leaf(self.suite.rows.leaf(raw.canonical(row)))
        if row['kind'] != 'event' or row['key'] == raw.MARKER:
            return
        key, position = row['key'], row['event']['position']
        previous = self.last_event.get(key)
        assert row['event']['tag'] == 1
        token = Token('Seen', key) if previous is None else Token('Spent', previous)
        assert token not in self.unique
        self.unique.add(token)
        self.tokens.append(token)
        self.last_event[key] = position

    def expected(self, publication):
        raise NotImplementedError('projection-only fixture has no index checkpoint')


class TwoLevelSchedule:
    """Exact page/threshold counts for the selected divisible-size fixtures.

    root_top is the root's current top-gadget generation. Its own top buffer
    flushes to the bottom grandchildren. Other recursive descendants are not
    implemented. Counts beyond a proposed capacity are intentionally retained.
    """
    def __init__(self, t, page_bits):
        self.k = t.bit_length() - 1
        assert t == 1 << self.k and self.k >= 8 and self.k % 4 == 0
        self.t, self.beta = t, page_bits
        assert page_bits > 0 and page_bits & (page_bits - 1) == 0
        self.g, self.s = 1 << (self.k // 4), 1 << (self.k // 2)
        page_field = page_bits.bit_length() - 1
        # Literal p,d,s,backpointer tuple widths: log beta + 5 log t.
        self.root_page = page_bits // (page_field + 5 * self.k)
        self.top_page = page_bits // (page_field + 5 * (self.k // 2))
        self.root_threshold = page_bits * self.s
        self.inner_threshold = page_bits * self.g
        assert self.root_page > 0 and self.top_page > 0
        assert self.root_threshold % self.root_page == 0
        assert self.inner_threshold % self.top_page == 0
        self.root_tail, self.top_tail, self.top_pending, self.root_top = [], [], [], []
        self.inner_bottom, self.outer_bottom = Counter(), Counter()
        self.generation = self.count = self.inner_flushes = self.maximum_inner_load = 0

    def prefix(self, distribution):
        return distribution >> (3 * self.k // 4)

    def append(self, distribution):
        assert 0 <= distribution < self.t
        self.count += 1
        self.root_tail.append(distribution)
        if len(self.root_tail) < self.root_page:
            return
        packet, self.root_tail = self.root_tail, []
        for value in packet:
            self.root_top.append(value)
            self.top_tail.append(value)
            if len(self.top_tail) == self.top_page:
                self.top_pending.extend(self.top_tail)
                self.top_tail = []
                if len(self.top_pending) == self.inner_threshold:
                    self.inner_bottom.update(self.prefix(x) for x in self.top_pending)
                    self.maximum_inner_load = max(self.maximum_inner_load, max(self.inner_bottom.values()))
                    self.top_pending = []
                    self.inner_flushes += 1
            assert len(self.top_pending) < self.inner_threshold
        if len(self.root_top) == self.root_threshold:
            self.outer_bottom.update(x >> (self.k // 2) for x in self.root_top)
            self.generation += 1
            self.root_top, self.top_tail, self.top_pending = [], [], []
            self.inner_bottom.clear()
        assert len(self.root_top) < self.root_threshold


def distribution(seed, token, bits):
    # Reproducible fixture, not a claim that SHA-256 is a k-wise independent family.
    digest = sha256(b'ats-monotone-gadget-cost/v1\0' + seed + token.encode()).digest()
    return int.from_bytes(digest, 'big') >> (256 - bits)


def suite():
    config = {name: sha256(('gadget-fixture/' + name).encode()).hexdigest()
              for name in ('mapper_id', 'source_id', 'source_format', 'roster_id')}
    config.update(auditors=4, faults=1, quorum=3)
    profile = dict(version='net-belt-raw-v1', word_bits=32, budget_bits=64,
                   count_limit=(1 << 28) - 1)
    return raw.Suite(config, profile)


def fixture(page_bits):
    params, model = suite(), TwoLevelSchedule(256, page_bits)
    replay = ProjectOnlyReplay(params)
    seed = sha256(b'public-fixture-seed/' + str(page_bits).encode()).digest()
    prepared = page_bits * model.t // 2
    attack_count = model.root_threshold - 2 * page_bits
    candidates = defaultdict(list)
    for number in range(prepared):
        blob = b'general-raw-record/' + number.to_bytes(8, 'big')
        replay.append(blob)
        token = replay.tokens[-1]
        assert token.kind == 'Seen' and len(replay.tokens) == number + 1
        key = raw.key_for(params.config['mapper_id'], blob)
        position = replay.last_event[key]
        assert position == 2 * number + 1
        future = Token('Spent', position)
        assert future not in replay.unique
        prefix = model.prefix(distribution(seed, future, model.k))
        candidates[prefix].append((blob, position))
        model.append(distribution(seed, token, model.k))

    # These fixture pages divide the generation thresholds exactly.
    assert model.count == prepared and not model.root_tail and not model.root_top
    assert model.generation == prepared // model.root_threshold
    assert max(model.outer_bottom.values()) <= model.root_threshold
    assert model.maximum_inner_load <= 2 * model.inner_threshold
    preparation_peak, generation = model.maximum_inner_load, model.generation
    target = max(candidates, key=lambda x: (len(candidates[x]), -x))
    assert len(candidates[target]) >= (prepared + model.g - 1) // model.g
    assert len(candidates[target]) >= attack_count
    selected = candidates[target][:attack_count]

    for blob, old_event in selected:
        before = len(replay.tokens)
        replay.append(blob)
        assert len(replay.tokens) == before + 1
        token = replay.tokens[-1]
        assert token == Token('Spent', old_event)
        value = distribution(seed, token, model.k)
        assert model.prefix(value) == target
        model.append(value)
        assert model.generation == generation  # No parent reset hides the overload.

    load = model.inner_bottom[target]
    lower = page_bits * (model.g * model.g - model.g - 4)
    assert load >= lower > model.inner_threshold
    assert load == 3 * model.inner_threshold  # Exact for these two finite fixtures.
    assert model.count < page_bits * model.t
    assert len(replay.unique) == len(replay.tokens) == prepared + attack_count
    assert sum(t.kind == 'Seen' for t in replay.tokens) == prepared
    assert sum(t.kind == 'Spent' for t in replay.tokens) == attack_count
    assert replay.events == 2 * replay.raw.count == 2 * (prepared + attack_count)
    assert replay.rows.count == replay.events + prepared + 2  # Sentinel and marker slots.
    real_counts = Counter(row['count'] for row in replay.current
                          if row['key'] not in (None, raw.MARKER))
    assert real_counts == Counter({1: prepared - attack_count, 2: attack_count})
    assert not replay.poisoned
    try:
        replay.expected(0)
    except NotImplementedError:
        pass
    else:
        raise AssertionError('projection-only state must not expose a checkpoint')
    return dict(t=model.t, page_bits=page_bits, root_page_records=model.root_page,
                top_page_records=model.top_page, prepared_keys=prepared,
                candidate_evaluations=prepared, largest_bucket=len(candidates[target]),
                target_bucket=target, selected_updates=attack_count,
                distinct_A_tokens=len(replay.unique), maximum_token_multiplicity=1,
                parent_generation=generation, parent_reset_during_attack=False,
                root_capacity=page_bits * model.t, final_A_count=model.count,
                preparation_max_inner_load=preparation_peak,
                nominal_inner_capacity=model.inner_threshold,
                target_inner_load=load, proved_fixture_lower_bound=lower,
                raw_records=replay.raw.count, canonical_rows=replay.rows.count,
                raw_root=replay.raw.root.hex(), row_root=replay.rows.root.hex())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = dict(fixtures=[fixture(64), fixture(128)],
                  scope='own-raw projection and two-level capacity counterexample',
                  implements_full_gadget=False, certifies_checkpoint=False,
                  tests_hash_independence=False, performance_experiment=False)
    encoded = json.dumps(result, indent=2) + '\n'
    if args.output:
        args.output.write_text(encoded)
    print(encoded, end='')


if __name__ == '__main__':
    main()
