import hashlib
import json
from pathlib import Path
import random
import time
import unittest

from archive import Stream, coordinate, physical_id
from lifecycle import anchor_lifetime, ranges, state_at
from reference import sized, topology, stream

HERE = Path(__file__).resolve().parent
EVIDENCE = {}
PROFILES = [(2,0),(3,1),(3,2),(3,5),(4,1),(4,2),(4,5)]


class Checks(unittest.TestCase):
    def test_range_lifetimes(self):
        profile = topology.Profile(2,0)
        rng = random.Random(22092026)
        values = list(range(1,65537))
        for bits in (32,64,127,257,521,1024,2048):
            for _ in range(24):
                n = rng.getrandbits(bits) | (1 << (bits-1))
                values.extend((n-1,n,n+1))
            for height in (0,1,2,bits//2,bits-1):
                a = (rng.getrandbits(max(0,bits-height-2)) << (height+2))
                born, dies = anchor_lifetime(a, height)
                values.extend(x for t in (born,dies) for x in (t-1,t,t+1) if x > 0)
        count = largest = 0
        for n in values:
            groups = topology.partition(topology.peaks(n,profile))
            actual = tuple(tuple((x.start,x.height) for x in group) for group in groups)
            states = ranges(n)
            self.assertEqual(actual, tuple(x.coordinates() for x in states), n)
            for state in states:
                self.assertLessEqual(state.first_time(), n)
                self.assertEqual(state, state_at(state.first_time(), state.height))
            count += len(states)
            largest = max(largest, n.bit_length())
        EVIDENCE['lifecycle'] = {'endpoints':len(values),'ranges':count,'max_endpoint_bits':largest}

    def test_implicit_id_domain(self):
        count = 0
        for radix,levels in PROFILES+[(3,20),(4,20)]:
            profile = topology.Profile(radix,levels)
            for height in range(62):
                width = profile.width(height)
                if width > sized.CAPACITY:
                    break
                maximum = sized.CAPACITY//width-1
                for index in {0,1,2,3,maximum//2,maximum}:
                    if index > maximum:
                        continue
                    node = physical_id(height,index)
                    self.assertEqual(coordinate(node),(height,index))
                    self.assertEqual(node & 1,0)
                    self.assertLess(node,4*(index+1)*width)
                    self.assertLess(node,1 << 63)
                    count += 1
        EVIDENCE['coordinates'] = {'checked':count,'capacity':sized.CAPACITY}

    def test_detached_history_equivalence(self):
        n = 96
        records = [i.to_bytes(8,'big') for i in range(n)]
        contexts = bytes([203])*32
        counts = {'appends':0,'checkpoints':0,'inclusions':0,'histories':0,'early_nodes':0,'reused_joins':0}
        for radix,levels in PROFILES:
            for kind in topology.KINDS:
                profile = topology.Profile(radix,levels)
                candidate = Stream(profile,kind,hashing=True)
                reference = sized.Prover(contexts,radix,levels,kind,records)
                for size in range(1,n+1):
                    candidate.append()
                    self.assertEqual(candidate.archive.tree(candidate.root,profile),reference.root(size))
                    for height,pool in enumerate(candidate.archive.physical):
                        self.assertIn(len(pool)-profile.completed(size,height),(0,1))
                    counts['appends'] += 1
                archive = candidate.archive
                checkpoints = [archive.checkpoint(size,kind) for size in range(n+1)]
                for size,cp in enumerate(checkpoints):
                    self.assertEqual(cp,reference.checkpoint(size))
                    counts['checkpoints'] += 1
                    for index in {0,size//2,max(0,size-1)} if size else ():
                        proof = archive.inclusion(size,index)
                        self.assertEqual(proof,reference.inclusion(size,index))
                        # Fresh verifier has no archive, node IDs or mutable state.
                        sized.Verifier(contexts,radix,levels,kind).inclusion(cp,index,records[index],proof)
                        counts['inclusions'] += 1
                    for old in range(size+1):
                        proof = archive.consistency(old,size)
                        self.assertEqual(proof,reference.consistency(old,size))
                        sized.Verifier(contexts,radix,levels,kind).consistency(checkpoints[old],cp,proof)
                        counts['histories'] += 1
                counts['early_nodes'] += archive.early
                counts['reused_joins'] += archive.reused
        EVIDENCE['detached_equivalence'] = counts

    def test_stream_accounting(self):
        rows = []
        for radix,levels in PROFILES:
            for kind in topology.KINDS:
                profile = topology.Profile(radix,levels)
                original = stream.Stream(profile,kind)
                candidate = Stream(profile,kind)
                for n in range(1,2049):
                    original.append()
                    candidate.append()
                    actual = candidate.archive.tree(candidate.root,profile)
                    self.assertEqual(actual,topology.root(n,profile,kind))
                    if n <= 16 or n & (n-1) == 0 or n == 2048:
                        self.assertEqual(original.archive.tree(original.root,profile),actual)
                    self.assertLessEqual(candidate.archive.materialized,len(original.archive.nodes))
                before = original.result()
                after = candidate.archive
                self.assertLess(after.payload_bytes(),before['emitted_packed_payload_bytes'])
                rows.append({'radix':radix,'levels':levels,'kind':kind,'n':candidate.n,
                             'original_nodes':len(original.archive.nodes),'candidate_nodes':after.materialized,
                             'original_payload_bytes':before['emitted_packed_payload_bytes'],
                             'candidate_payload_bytes':after.payload_bytes(),'physical_pool_lengths':list(map(len,after.physical)),
                             'meta_nodes':len(after.meta),'early_materializations':after.early,'reused_physical_joins':after.reused,
                             'original_branch_blocks':before['branch_compression_blocks'],
                             'candidate_branch_blocks':after.blocks,'candidate_max_append_hashes':candidate.max_hashes,
                             'original_max_append_hashes':original.max_hashes})
        (HERE/'small-results.json').write_text(json.dumps(rows,indent=2)+'\n')
        EVIDENCE['accounting'] = {'profiles':len(rows),'appends_per_archive':2048,
                                 'roots_compared_with_static_topology':2048*len(rows),
                                 'roots_also_compared_with_frozen_stream':23*len(rows)}


if __name__ == '__main__':
    start = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Checks)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    evidence = {'passed':result.wasSuccessful(),'tests':result.testsRun,'seconds':time.monotonic()-start,
                'checks':EVIDENCE,'source_sha256':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in HERE.glob('*.py')}}
    (HERE/'test-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
