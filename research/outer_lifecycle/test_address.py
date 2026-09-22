from functools import lru_cache
import hashlib
import json
from pathlib import Path
import random
import sys
import time
import unittest

from address import Oracle
from canonical import CanonicalOracle
from geometry import (first_activation, first_changed, first_score, minimum_suffix,
                      period, range_at, range_mask, topology)
from lifecycle import ranges

HERE = Path(__file__).resolve().parent
EVIDENCE = {}


class Checks(unittest.TestCase):
    def test_masks_intervals_and_prefixes(self):
        seen = {}
        total = 0
        for n in range(1,65537):
            current = ranges(n)
            self.assertEqual(range_mask(n),sum(1 << s.height for s in current))
            weights = [(1 << (s.height+1))-(0 if s.repeated else 1 << s.last) for s in current]
            self.assertTrue(all(a >= 2*b for a,b in zip(weights,weights[1:])))
            for i,state in enumerate(current):
                self.assertEqual(range_at(n,i),state)
                start,end,exponent = period(state)
                self.assertTrue(start <= n < end)
                self.assertEqual(end-start,1 << exponent)
                self.assertEqual((start+1) % (end-start),0)
                self.assertEqual(seen.setdefault(state,current[:i]),current[:i])
                total += 1
            old = ranges(n-1) if n > 1 else ()
            changed = next((i for i,(a,b) in enumerate(zip(old,current)) if a != b),min(len(old),len(current)))
            self.assertEqual(first_changed(n),changed)
        EVIDENCE['geometry'] = {'endpoints':65536,'state_checks':total,'distinct_states':len(seen)}

    def test_count_thresholds(self):
        total = 0
        global_first = {0:0}
        for bits in range(18):
            found = {0:0}
            for x in range(1 << bits,1 << (bits+1)):
                count = range_mask(x-1).bit_count()
                for required in range(1,count+1):
                    found.setdefault(required,x-(1 << bits))
                    global_first.setdefault(required,x)
                total += 1
            for required in range(max(found)+2):
                self.assertEqual(minimum_suffix(bits,0,1,required),found.get(required))
        for required,value in global_first.items():
            self.assertEqual(first_score(required),value)
        for required in range(65):
            power = 1 << (3*(required//2))
            closed = 6*(power-1)//7 if required % 2 == 0 else (20*power-6)//7
            self.assertEqual(first_score(required),closed)
        EVIDENCE['thresholds'] = {'exhaustive_words':total,'closed_form_values_checked':65,
                                   'digit_table_cache':minimum_suffix.cache_info()._asdict()}

    def test_first_actual_root_value_occurrences(self):
        checks = 0
        for kind in topology.KINDS:
            oracle = CanonicalOracle(kind)
            first, prefixes, state_first = {}, {}, {}
            for n in range(1,4097):
                current = ranges(n)
                values = tuple(oracle.inner(s) for s in current)
                for r,state in enumerate(current):
                    value = values[r]
                    self.assertEqual(prefixes.setdefault(value,values[:r]),values[:r])
                    for required in range(len(current)-r):
                        first.setdefault((value,required),n)
                        state_first.setdefault((state,required),n)
                        self.assertEqual(oracle.program.table(state).first(state,required),first[value,required])
                        self.assertEqual(first_activation(state,r,r+1+required),state_first[state,required])
                        checks += 1
        EVIDENCE['value_births'] = {'profiles':4,'endpoints_per_profile':4096,'first_occurrence_checks':checks}

    def test_complete_stored_address_oracles(self):
        rows = []
        n = 16384
        roots = addresses = 0
        for kind in topology.KINDS:
            raw, canonical = Oracle(kind),CanonicalOracle(kind)
            for size in range(1,n+1):
                raw.append()
                canonical.append()
                expected = topology.root(size,topology.Profile(2,0),kind)
                self.assertEqual(raw.tree(raw.current),expected)
                self.assertEqual(canonical.tree(canonical.current),expected)
                roots += 2
            for oracle in (raw,canonical):
                for reference,children in oracle.seen.items():
                    self.assertEqual(oracle.decoded_children(reference),children)
                    addresses += 1
            rows.append({'kind':kind,'n':n,'raw_state_outer_nodes':len(raw.seen),
                         'canonical_value_outer_nodes':len(canonical.seen),
                         'raw_max_outer_hashes_per_append':raw.max_new,
                         'canonical_max_outer_hashes_per_append':canonical.max_new,
                         'public_max_joins':canonical.program.stride,
                         'canonical_reused_outer_operations':canonical.reused,
                         'activation_table_entries_loaded':sum(len(row) for v in canonical.program.values.values() for row in v.rows.values()),
                         'activation_table_max_word_bits_for_this_run':n.bit_length(),
                         'oracle_is_measured_archive':False})
        (HERE/'address-results.json').write_text(json.dumps(rows,indent=2)+'\n')
        EVIDENCE['stored_oracles'] = {'profiles':4,'endpoints_per_profile':n,'historical_root_comparisons':roots,
                                      'decoded_child_pairs':addresses}

    def test_large_detached_geometries(self):
        rng = random.Random(22092026)
        endpoints = [x for bits in (61,65,127) for x in ((1 << bits)-2,(1 << bits)-1,1 << bits,(1 << bits)+1)]
        for bits in (61,65,127):
            endpoints += [rng.getrandbits(bits) | 1 << (bits-1) for _ in range(12)]
        endpoints += [first_score(count)-1 for count in range(8,45,4)]
        count = 0
        for kind in topology.KINDS:
            oracle = CanonicalOracle(kind,128)
            @lru_cache(None)
            def decode(operand):
                if operand[0] == 'outer':
                    children = oracle.decoded_children(operand[1])
                    return topology.join(tuple(decode(x) for x in children))
                return oracle.tree(operand)
            for n in endpoints:
                root_pc = oracle.program.base.steps[range_mask(n).bit_count()][1]
                operand = oracle.operand(n,root_pc)
                self.assertEqual(decode(operand),topology.root(n,topology.Profile(2,0),kind))
                count += 1
        EVIDENCE['large_geometry'] = {'root_comparisons':count,'max_endpoint_bits':max(map(int.bit_length,endpoints)),
                                      'checks_storage_availability':False}


if __name__ == '__main__':
    sys.setrecursionlimit(10000)
    start = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    evidence = {'passed':result.wasSuccessful(),'tests':result.testsRun,'seconds':time.monotonic()-start,
                'checks':EVIDENCE,'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                    for name in ('geometry.py','address.py','canonical.py','test_address.py')}}
    (HERE/'test-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
