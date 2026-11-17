"""Compare charged table and sorting network roots at every original source cut."""

from collections import Counter
from itertools import product
import json
from random import Random

from check_packed_digit_runs import exercise
from check_retained_fifo_source import records
import check_selective_raw as raw
import coarse_rank_source as source
from coarse_rank_tape import read
from packed_digit_runs import Layout, TableLayout


def check():
    rng, counts = Random(317), Counter()
    table_cells = []
    for bits, lanes in ((1, 2), (2, 2), (3, 2), (1, 4)):
        network = Layout(bits, lanes)
        radix = 1 << bits
        states = sum(radix**n for n in range(lanes+1))
        cells = (1 << (lanes*network.width))+states+states*states
        try:
            TableLayout(bits, lanes, cells-1)
        except ValueError:
            pass
        else:
            raise AssertionError('underfunded table accepted')
        t = TableLayout(bits, lanes, cells)
        assert cells == t.table_cells == len(t.compact)+len(t.sorts)+len(t.windows)
        table_cells.append(cells)
        for n in range(lanes+1):
            for values in product(range(radix), repeat=n):
                assert t.sorted_run(values).words == network.sorted_run(values).words
                counts['base_states'] += 1
        for _ in range(200):
            a,b = [[rng.randrange(radix) for _ in range(rng.randrange(15*lanes))] for _ in range(2)]
            assert t.sorted_run(a).words == network.sorted_run(a).words
            exercise(t, sorted(a), sorted(b), counts)
    original = raw.example_suite()
    baseline = source.Suite(original, 2, 8, 2, 2)
    accelerated = source.Suite(original, 2, 8, 2, 2, table_cells=table_cells[1])
    assert baseline.ctx == accelerated.ctx
    writer = source.Producer(accelerated, raw.decode_labels)
    separate = source.Auditor(baseline, raw.decode_labels)
    inputs = records()
    pins = []
    for i, blob in enumerate(inputs):
        writer.append(blob)
        separate.append(blob)
        pin = writer.index.pin()
        assert separate.index.pin() == pin and writer.raw.manager.root == separate.raw.root
        assert writer.rows.manager.root == separate.rows.root
        counts['identical_raw_cuts'] += 1
        if i % 4 == 0 or i == len(inputs)-1:
            pins.append(pin)
    writer.detach()
    for pin in pins:
        for slot in {0, pin.slots-1, pin.slots//2}:
            proof = writer.index.prove(pin, slot)
            got = read(baseline.rank, pin, slot, proof)
            assert writer.row(got)['slot'] == slot
            counts['cross_backend_original_openings'] += 1
    return dict(table_cells=table_cells, counts=dict(counts), final_root=pin.root.hex(),
                timing_run=False, complete_sota_confirmed=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
