"""Count hot-path windows and minimize the two explicit width-dependent envelopes."""

from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import log2, sqrt
from random import Random

import check_selective_raw as raw
from coarse_rank_tape import Profile, Tape, read
from cold_fifo_witness import TraceSuite
from packed_digit_runs import Layout, Packed


class Counted(Layout):
    def __init__(self, bits, lanes):
        super().__init__(bits, lanes)
        self.windows = self.bases = self.gates = 0

    def sort_window(self, word, n):
        self.bases += 1
        return super().sort_window(word, n)

    def merge_window(self, *args):
        self.windows += 1
        return super().merge_window(*args)

    def exchange(self, *args):
        self.gates += 1
        return super().exchange(*args)


class Scalar(Layout):
    def sorted_run(self, values):
        return Packed.from_values(self, sorted(values))


def hot(rows, bits, lanes):
    p = Profile(sha256(b'word-width trace').digest(), 12, bits, lanes, lanes, bits)
    p.layout = layout = Counted(bits, lanes)
    reference = Profile(sha256(b'word-width trace').digest(), 12, bits, lanes, lanes, bits)
    reference.layout = Scalar(bits, lanes)
    writer, auditor = Tape(p), Tape(reference, retain=False)
    source = raw.Replay(TraceSuite(raw.example_suite(), 751), raw.decode_labels)
    blob = raw.encode_record([], b'')
    for _ in range(rows):
        source.append(blob)
    for slot, ordinal in source.index.batch:
        assert ordinal == writer.positions.rows
        writer.append(slot)
        auditor.append(slot)
    pin = writer.pin()
    assert pin == auditor.pin() and pin.slots == 2 and pin.rows == rows+2
    states = [node for level in writer.levels for node in level]
    expected = sum(len(entries)*(1 << h) for node in states for h, entries in enumerate(node.catalogs) if h)
    bases = sum(len(node.catalogs[0]) for node in states if node.catalogs)
    assert layout.windows == expected and layout.bases == bases
    assert layout.gates == layout.windows*len(layout.swaps)+bases*len(layout.sort_stages)
    heights = min(bits, (rows//lanes).bit_length()-2)
    guaranteed = p.depth*heights*(rows//(2*lanes))
    assert expected >= guaranteed
    writer.detach()
    assert read(p, pin, 1, writer.prove(pin, 1)) == pin.rows-1
    return dict(digits=p.depth, s=bits, u=lanes, rows=pin.rows, base_windows=bases,
                merged_windows=expected, lower=guaranteed, compare_exchange_stages=layout.gates)


def optimal(h):
    def leading(s):
        d = (h+s-1)//s
        u = 1 << ((h//s).bit_length()-1)
        return (d+s*u.bit_length(), d+s)
    n = min(range(1,h+1), key=lambda s: leading(s)[0])
    t = min(range(1,h+1), key=lambda s: leading(s)[1])
    network, table = leading(n)[0], leading(t)[1]
    assert 0.7*sqrt(h*log2(h)) <= network <= 4*sqrt(h*log2(h))
    assert 1.9*sqrt(h) <= table <= 2.3*sqrt(h)
    return dict(width=h, network_digit=n, network_envelope=network, table_digit=t, table_envelope=table)


def check():
    counts, rng = Counter(), Random(613)
    for s, u in ((1,8),(2,4),(3,2),(4,16),(9,32)):
        p = Layout(s,u)
        cases = (product(range(1 << s), repeat=n) for n in range(u+1)) if u <= 8 else ()
        for seqs in cases:
            for seq in seqs:
                assert p.sorted_run(seq).words == Packed.from_values(p,sorted(seq)).words
                counts['exhaustive_base_inputs'] += 1
        for _ in range(100):
            seq = [rng.randrange(1 << s) for _ in range(rng.randrange(7*u+1))]
            assert p.sorted_run(seq).words == Packed.from_values(p,sorted(seq)).words
            counts['multiword_sorts'] += 1
    return dict(counts=dict(counts), hot=[hot(640,s,u) for s,u in ((2,4),(3,4),(4,2))],
                leading_optima=[optimal(1 << k) for k in range(5,18)],
                unconditional_network_and_eager_windows=True, complete_sota_confirmed=False, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
