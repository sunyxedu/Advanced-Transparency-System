"""Compare lazy descriptors and programs with the earlier independent trees."""
from dataclasses import asdict
import json
from pathlib import Path
import random
import sys
import unittest
import model

HERE = Path(__file__).resolve().parent
PROFILES = (('flat', 8), ('nested', 0), ('nested', 8))
TWO_EXTRA_OLD = 175370011495699346458514167796025085398140686569432045040702023559401187572324
TWO_EXTRA_NEW = 175370011495699346458514167796198683918040174956201226339983540019489624550043
sys.setrecursionlimit(20000)


def expanded(node):
    if node.key[0] == 'physical':
        return model.prior.perfect(node.start, node.key[2], 2)
    return model.prior.join(tuple(expanded(x) for x in node.children()))


def close(program, cut):
    stack, at = [], 0
    for operation in program:
        if operation == 0:
            stack.append(cut[at])
            at += 1
        else:
            assert operation == 2 and len(stack) >= 2
            right, left = stack.pop(), stack.pop()
            stack.append(model.prior.join((left, right)))
    assert at == len(cut) and len(stack) == 1
    return stack[0]


def oracle_count(old, new):
    """Same independent coarsest refinement, without hashing Python trees."""
    a, b, count = [old], [new], 0
    while a:
        x, y = a[-1], b[-1]
        assert x.start == y.start
        if x == y:
            a.pop()
            b.pop()
            count += 1
        else:
            stack = a if x.size >= y.size else b
            stack.extend(reversed(stack.pop().children()))
    return count+len(b)


def check_plan(m, n, mode, flat_limit):
    cut, prefix, old_program, new_program, work = model.plan(m, n, mode, flat_limit)
    counters = asdict(work)  # Full-tree validation is not part of lazy work.
    opaque = [expanded(x) for x in cut]
    old = model.prior.root(m, 2, mode, flat_limit)
    new = model.prior.root(n, 2, mode, flat_limit)
    assert close(old_program, opaque[:prefix]) == old, (m, n, mode, flat_limit)
    assert close(new_program, opaque) == new, (m, n, mode, flat_limit)
    minimum = oracle_count(old, new)
    assert len(cut) >= minimum
    return {'old': str(m), 'new': str(n), 'bits': n.bit_length(),
            'increment': str(n-m), 'mode': mode, 'flat_limit': flat_limit,
            'cut_nodes': len(cut), 'minimum_cut_nodes': minimum,
            'old_program_bytes': len(old_program), 'new_program_bytes': len(new_program),
            **counters}


def large_cases():
    for h in (4, 8, 16, 32, 64, 128, 256, 512, 1024):
        for multiple in (1, 2, 7):
            birth = multiple*(1 << h)+(1 << (h-1))-1
            for d in (1, 2, 16, 256):
                if d < birth:
                    yield birth-d, birth, 'high_merge'
        for d in (1, 2, 16, 256):
            for shift in (-1, 0, 1):
                n = (1 << h)+shift
                if d < n:
                    yield n-d, n, 'power_boundary'
        for pattern in ('01', '001', '011', '0001', '0111'):
            prefix = int(('1'+pattern*h)[-h:], 2) | 1
            n = (prefix << h)-1
            yield n-1, n, 'patterned_high_merge'
    rng = random.Random(21092026)
    for bits in (16, 32, 64, 128, 256, 512, 1024):
        for _ in range(20):
            n = (1 << bits) | rng.getrandbits(bits)
            d = min(n-1, 1+rng.getrandbits(rng.randrange(0, bits)))
            yield n-d, n, 'random'
    # Earlier observed descriptor over-refinement, not an incorrect cut.
    n = 20332190930907631481
    yield n-1, n, 'nonminimal_descriptor_regression'
    yield TWO_EXTRA_OLD, TWO_EXTRA_NEW, 'two_extra_descriptors_regression'


class Tests(unittest.TestCase):
    def test_full_shapes_and_exact_key_semantics(self):
        known = {}
        for n in range(1, 1025):
            for mode, limit in PROFILES:
                factory = model.Factory()
                root = factory.root(n, mode, limit)
                self.assertEqual(expanded(root), model.prior.root(n, 2, mode, limit))
                todo = [root]
                while todo:
                    node = todo.pop()
                    meaning = expanded(node)
                    if node.key in known:
                        self.assertEqual(known[node.key], meaning)
                    else:
                        known[node.key] = meaning
                    if node.key[0] != 'physical':
                        todo.extend(node.children())

    def test_all_small_historical_pairs(self):
        for n in range(2, 130):
            for m in range(1, n):
                for mode, limit in PROFILES:
                    check_plan(m, n, mode, limit)

    def test_two_extra_pieces_can_be_required_by_these_descriptors(self):
        row = check_plan(TWO_EXTRA_OLD, TWO_EXTRA_NEW, 'nested', 0)
        self.assertEqual(row['cut_nodes'], 201)
        self.assertEqual(row['minimum_cut_nodes'], 199)

    def test_large_endpoints_and_record_operation_counts(self):
        rows = []
        for m, n, kind in large_cases():
            for mode, limit in PROFILES:
                row = check_plan(m, n, mode, limit)
                row['kind'] = kind
                rows.append(row)
        (HERE/'results.json').write_text(json.dumps(rows, indent=2)+'\n')


if __name__ == '__main__':
    unittest.main()
