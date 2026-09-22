"""Exact schedule/coherence checks and independent native-count comparisons."""
import heapq
import importlib.util
import json
from pathlib import Path
import random
import sys
import unittest
import model
import stream

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('quad_frozen_buffered',HERE.parent/'buffered_bagging/model.py')
frozen = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = frozen
spec.loader.exec_module(frozen)
PROFILES = [(2,0),(3,1),(3,2),(3,3),(4,1),(4,2),(4,3),(7,1)]
sys.setrecursionlimit(20000)


def convert(node,profile):
    if node.height is not None:
        return model.perfect(node.start,node.height,profile)
    return model.join(tuple(convert(x,profile) for x in node.children()))


def close(tree,cut):
    todo,values,at,blocks,hashes = [(tree,False)],[],0,0,0
    while todo:
        node,finish = todo.pop()
        if finish:
            arity = len(node.children())
            children = values[-arity:]
            del values[-arity:]
            values.append(model.join(children))
            blocks += model.branch_blocks(arity)
            hashes += 1
        elif at < len(cut) and node == cut[at]:
            values.append(cut[at])
            at += 1
        else:
            todo.append((node,True))
            todo.extend((x,False) for x in reversed(node.children()))
    assert at == len(cut) and values == [tree]
    return blocks,hashes


def heap_calendar(profile,limit):
    queue,forest,groups,merges = [],[],[],0
    for h in range(1,128):
        birth = profile.width(h)+profile.delay(h)
        if birth > limit:
            break
        heapq.heappush(queue,(birth,h,0))
    maximum = 0
    for n in range(1,limit+1):
        forest.append(model.perfect(n-1,0,profile))
        due = None
        if queue and queue[0][0] == n:
            when,due,start = heapq.heappop(queue)
            assert not queue or queue[0][0] > n
            at = next(i for i,x in enumerate(forest) if x.start == start)
            arity = profile.arity(due)
            children = forest[at:at+arity]
            assert len(children) == arity and all(x.height == due-1 for x in children)
            forest[at:at+arity] = [model.join(children)]
            width = profile.width(due)
            if when+width <= limit:
                heapq.heappush(queue,(when+width,due,start+width))
            merges += 1
        assert profile.event(n) == due
        assert forest == model.peaks(n,profile)
        assert n+merges == profile.retained_hashes(n)
        updated = model.partition(forest)
        common = model.common_prefix(groups,updated)
        maximum = max(maximum,len(groups)-common,len(updated)-common)
        assert maximum <= 3
        groups = updated
        if n > 1:
            model.decomposition(n-1,n,profile)
    return {'low_radix':profile.low_radix,'low_levels':profile.low_levels,'appends':limit,
            'mountain_merges':merges,'maximum_changed_range_suffix':maximum}


class Tests(unittest.TestCase):
    def test_source_events_and_range_coherence(self):
        rows = [heap_calendar(model.Profile(*p),32768) for p in PROFILES]
        (HERE/'calendar-results.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_binary_and_ternary_topologies_match_frozen_models(self):
        for levels in range(4):
            profile = model.Profile(3,levels)
            for kind in model.KINDS:
                for n in list(range(1,258))+[4096,6561,65536,1000003]:
                    old = frozen.root(n,frozen.Profile(levels),'flat' if kind=='flat' else 'nested',8 if kind=='nested8' else 0,kind=='buffered')
                    self.assertEqual(model.root(n,profile,kind),convert(old,profile))

    def test_all_small_history_pairs_and_streaming_roots(self):
        for radix,levels in PROFILES:
            profile = model.Profile(radix,levels)
            for kind in model.KINDS:
                generator = stream.Stream(profile,kind)
                roots = [None]
                for n in range(1,130):
                    generator.append()
                    root = model.root(n,profile,kind)
                    self.assertEqual(generator.archive.tree(generator.root,profile),root)
                    if n <= 65:
                        roots.append(root)
                for n in range(2,66):
                    for m in range(1,n):
                        cut,prefix,_ = model.common_cut(roots[m],roots[n])
                        close(roots[m],cut[:prefix])
                        close(roots[n],cut)

    def test_emitted_counts_reproduce_the_frozen_native_benchmark(self):
        evidence = json.loads((HERE.parent/'buffered_bagging/native/measurements-2026-09-22.json').read_text())
        rows = [r for r in evidence['runs'] if r['n']==65536 and r['repetition']==0]
        assert len(rows) == 9
        checked = []
        for row in rows:
            generator = stream.Stream(model.Profile(3,row['ternary_levels']),row['mode'])
            for _ in range(row['n']):
                generator.append()
            actual = generator.result()
            self.assertEqual([generator.archive.counts.get(b,0) for b in (0,2,3)],row['node_counts'])
            self.assertEqual(actual['emitted_nodes'],row['nodes'])
            self.assertEqual(actual['emitted_packed_payload_bytes'],row['retained_payload_bytes'])
            self.assertEqual(actual['max_append_branch_hashes'],row['max_append_hashes'])
            self.assertEqual(actual['max_stack_ops'],row['max_stack_ops'])
            self.assertEqual(actual['program_max_joins'],row['program_max_joins'])
            checked.append(actual)
        (HERE/'native-count-crosscheck.json').write_text(json.dumps(checked,indent=2)+'\n')

    def test_large_endpoints_and_carry_boundaries(self):
        rows = []
        for radix,levels in [(4,1),(4,2),(4,3),(7,1)]:
            profile = model.Profile(radix,levels)
            cases = []
            for h in sorted({2,3,levels,levels+1,levels+2,8,16,32,64,128,256,512,1024}):
                if h < 1:
                    continue
                for multiple in (1,2,7):
                    n = multiple*profile.width(h)+profile.delay(h)
                    for increment in (1,2,16,256):
                        if increment < n:
                            cases.append((n-increment,n))
            rng = random.Random(27092026)
            for bits in (32,64,128,256,512,1024):
                for _ in range(8):
                    n = (1<<bits)|rng.getrandbits(bits)
                    d = 1+rng.getrandbits(rng.randrange(bits))
                    cases.append((n-d,n))
            for m,n in cases:
                counters = model.decomposition(m,n,profile)
                for kind in ('nested','buffered'):
                    old,new = model.root(m,profile,kind),model.root(n,profile,kind)
                    cut,prefix,_ = model.common_cut(old,new)
                    old_blocks,_ = close(old,cut[:prefix])
                    new_blocks,_ = close(new,cut)
                    for recency in sorted({1,2,16,256,n//2,n}):
                        if recency > n:
                            continue
                        height = profile.recency_height(recency)
                        overhead = 4*((radix*(height+1)).bit_length()-1)+7
                        siblings,branches,blocks = model.profile_path(new,n-recency)
                        assert siblings <= profile.bottom_siblings(height)+overhead
                        assert branches <= height+overhead
                        assert blocks <= profile.bottom_blocks(height)+overhead
                    rows.append({'low_radix':radix,'low_levels':levels,'kind':kind,
                                 'old':str(m),'new':str(n),'increment':str(n-m),'bits':n.bit_length(),
                                 'cut_nodes':len(cut),'old_cut_nodes':prefix,
                                 'closing_compression_blocks':old_blocks+new_blocks,**counters})
        (HERE/'history-results.json').write_text(json.dumps(rows,indent=2)+'\n')


if __name__ == '__main__':
    unittest.main()
