import hashlib
import json
from pathlib import Path
import random
import time
import unittest

from compiler import Template, coordinate, events, resolve, stage_index, topology, stream
from lifecycle import ranges

HERE = Path(__file__).resolve().parent
EVIDENCE = {}


class Checks(unittest.TestCase):
    def test_complete_event_inversion(self):
        rng = random.Random(22092026)
        values = list(range(1,65537))
        for bits in (64,127,257,521,1024,2048):
            for _ in range(32):
                n = rng.getrandbits(bits) | 1 << (bits-1)
                values.extend((n-1,n,n+1))
            for n in ((1 << bits)-1,1 << bits,(1 << bits)+1):
                values.extend((n-1,n,n+1))
        changes = largest = 0
        for n in values:
            previous = set(ranges(n-1)) if n > 1 else set()
            current = set(ranges(n))
            result = events(n)
            self.assertEqual({x for _,x in result},current-previous,n)
            self.assertLessEqual(len(result),2)
            changes += len(result)
            largest = max(largest,n.bit_length())
        EVIDENCE['events'] = {'endpoints':len(values),'new_range_states':changes,'max_endpoint_bits':largest}

    def test_template_roots_and_dependencies(self):
        rows = []
        checks = 0
        for kind in topology.KINDS:
            for height in list(range(97))+[127,255,511]:
                template = Template(height,kind)
                reference_program = stream.Program('nested' if kind == 'buffered' else kind,height+2)
                self.assertLessEqual(template.max_calls,reference_program.max_joins)
                available = set()
                for stage in template.stages:
                    now = stage.state.first_time()
                    for node in stage.inputs:
                        h,index = coordinate(node)
                        end = (index+1) << h
                        delay = topology.Profile(2,0).delay(h) if h else 0
                        self.assertLessEqual(end+delay,now)
                    available.update(stage.inputs)
                    for call in stage.calls:
                        self.assertIn(call.left,available)
                        self.assertIn(call.right,available)
                        self.assertNotIn(call.result,available)
                        available.add(call.result)
                    self.assertIn(stage.root,available)
                    roots = [topology.perfect(start,h,topology.Profile(2,0)) for start,h in stage.state.coordinates()]
                    mode, limit = ('flat' if kind == 'flat' else 'nested'),(8 if kind == 'nested8' else 0)
                    expected = topology.bag(roots,mode,limit)
                    self.assertEqual(template.tree(stage.root),expected)
                    checks += 1
                if kind == 'flat':
                    self.assertEqual(len(template.meta),max(0,2*height-1))
                rows.append({'kind':kind,'height':height,'stages':len(template.stages),
                             'meta_slots':len(template.meta),'calls':sum(len(x.calls) for x in template.stages),
                             'max_calls_per_stage':template.max_calls,'frozen_stack_max_joins':reference_program.max_joins})
        (HERE/'template-results.json').write_text(json.dumps(rows,indent=2)+'\n')
        EVIDENCE['templates'] = {'profiles':len(rows),'roots':checks,'maximum_anchor_height':511}

    def test_sequential_pools_and_references(self):
        n = 32768
        count = 0
        rows = []
        for kind in topology.KINDS:
            templates = [Template(h,kind) for h in range(n.bit_length()+1)]
            stride = max(t.max_calls for t in templates)
            pools = [0]*len(templates)
            for now in range(1,n+1):
                for event,state in events(now):
                    template = templates[state.height]
                    stage = template.stages[stage_index(state)]
                    anchor = state.start >> (state.height+2)
                    for ordinal,call in enumerate(stage.calls):
                        if call.result >= 0:
                            continue
                        slot = -call.result-1
                        self.assertEqual(template.pool_index(anchor,slot),pools[state.height])
                        reference = template.reference(anchor,slot,stride)
                        self.assertEqual(reference,now*(2*stride)+event*stride+ordinal)
                        self.assertEqual(resolve(reference,stride,templates),(state.height,anchor,slot))
                        pools[state.height] += 1
                        count += 1
            # Address inversion is independent of available physical memory.
            for template in templates:
                for slot in range(len(template.meta)):
                    anchor = (1 << 2048)+slot
                    reference = template.reference(anchor,slot,stride)
                    self.assertEqual(resolve(reference,stride,templates),(template.height,anchor,slot))
                    count += 1
            rows.append({'kind':kind,'n':n,'stride':stride,'inner_pool_lengths':pools,
                         'stored_inner_hashes':sum(pools),'inner_digest_payload_bytes':48*sum(pools),
                         'child_and_size_metadata_bytes_removed_from_explicit_nodes':24*sum(pools)})
        (HERE/'pool-results.json').write_text(json.dumps(rows,indent=2)+'\n')
        EVIDENCE['pools'] = {'profiles':len(rows),'endpoints_per_profile':n,'reversible_references':count,
                             'largest_anchor_index_bits':2049}


if __name__ == '__main__':
    start = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    evidence = {'passed':result.wasSuccessful(),'tests':result.testsRun,'seconds':time.monotonic()-start,
                'checks':EVIDENCE,'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                    for name in ('compiler.py','test_compiler.py')}}
    (HERE/'test-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
