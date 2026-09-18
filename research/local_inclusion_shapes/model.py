"""Direct binary-MMB inclusion shapes; no archive or hash implementation.

This diagnostic derives only the queried path. It does not remove the hash
reconstruction required by a compact historical prover, nor handle prefix
consistency. Counted operations use a word capable of holding the endpoint.
"""
from dataclasses import dataclass
import importlib.util
import json
from pathlib import Path
import random
import sys
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('radix_shape_prior',HERE.parent/'radix_delayed/model.py')
prior = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = prior
spec.loader.exec_module(prior)


@dataclass(frozen=True)
class Sibling:
    start: int
    end: int
    left: bool


@dataclass
class Work:
    peak_probes: int = 0
    boundary_probes: int = 0
    outputs: int = 0
    selection_probes: int = 0
    far_selects: int = 0


class Forest:
    def __init__(self,n,work):
        assert n >= 1
        self.n = n
        self.x = n+1
        self.t = self.x.bit_length()-1
        self.mask = (self.x >> 1) & ~(self.x & (self.x >> 2)) & ((1 << (self.t-1))-1)
        self.ranges = self.mask.bit_count()+1
        self.work = work

    def tail(self,k):
        assert 0 <= k <= self.t
        mask = (1 << k)-1
        return mask+(self.x & mask)

    def peak(self,j):
        return self.n-self.tail(j+1), self.n-self.tail(j)

    def locate(self,index):
        assert 0 <= index < self.n
        recency = self.n-index
        k = (recency+1).bit_length()-1
        self.work.peak_probes += 1
        j = k-1 if self.tail(k) >= recency else k
        below = self.mask & ((1 << j)-1)
        lo = below.bit_length()
        above = self.mask & ~((1 << j)-1)
        hi = (above & -above).bit_length()-1 if above else self.t-1
        return j,lo,hi,below.bit_count()+1

    def first_boundaries(self,count):
        assert 0 <= count < self.ranges
        out,mask = [],self.mask
        for _ in range(count):
            self.work.boundary_probes += 1
            bit = mask & -mask
            mask ^= bit
            j = bit.bit_length()-1
            out.append(self.n-self.tail(j+1))
        return out

    def selected_boundary(self,rank):
        """Portable binary selection: O(log word bits) popcount steps.

        This is deliberately not called a unit-cost arbitrary-width select.
        For a 64-bit mask it takes at most six iterations.
        """
        assert 1 <= rank <= self.mask.bit_count()
        self.work.far_selects += 1
        mask,offset = self.mask,0
        width = 1 << (mask.bit_length()-1).bit_length()
        while width > 1:
            self.work.selection_probes += 1
            half = width//2
            low = mask & ((1 << half)-1)
            count = low.bit_count()
            if rank <= count:
                mask = low
            else:
                mask >>= half
                offset += half
                rank -= count
            width = half
        assert mask == 1 and rank == 1
        return self.n-self.tail(offset+1)


def perfect_path(start,end,index):
    out = []
    while end-start > 1:
        middle = (start+end)//2
        if index < middle:
            out.append(Sibling(middle,end,False)); end = middle
        else:
            out.append(Sibling(start,middle,True)); start = middle
    return list(reversed(out))


def mmb_path(n,index,work):
    f = Forest(n,work)
    j,lo,hi,rank = f.locate(index)
    start,end = f.peak(j)
    range_start = n-f.tail(hi+1)
    out = []  # root to mountain
    boundary = n
    for at in f.first_boundaries(rank-1):
        out.append(Sibling(at,boundary,False)); boundary = at
    if range_start:
        out.append(Sibling(0,range_start,True))
    for k in range(lo,j):
        a,b = f.peak(k)
        out.append(Sibling(a,b,False))
    if start > range_start:
        out.append(Sibling(range_start,start,True))
    return perfect_path(start,end,index)+list(reversed(out))


def fold_path(n,index):
    out = [Sibling(0,index,True)] if index else []
    out += [Sibling(j,j+1,False) for j in range(index+1,n)]
    return out


def nested_path(n,index,flat_limit,work):
    f = Forest(n,work)
    j,lo,hi,rank = f.locate(index)
    start,end = f.peak(j)
    out = perfect_path(start,end,index)
    length = hi-lo+1
    local_index = hi-j
    bag = lambda count, at: fold_path(count,at) if count <= flat_limit else mmb_path(count,at,work)
    local = bag(length,local_index)
    def local_boundary(k):
        return n-f.tail(hi+1-k)
    out += [Sibling(local_boundary(s.start),local_boundary(s.end),s.left) for s in local]
    outer = bag(f.ranges,f.ranges-rank)
    needed = {f.ranges-k for s in outer for k in (s.start,s.end) if 0 < k < f.ranges}
    budget = min(f.ranges-1,3*rank)
    # A long inner range may begin arbitrarily far to the left. Its left
    # boundary is the only exception to the near-tip boundary enumeration.
    # Ignoring this exception fails already at n=7859730850 and recency one.
    far = {k for k in needed if k > budget}
    assert len(far) <= 1
    boundaries = f.first_boundaries(min(budget,max(needed,default=0)))
    selected = {k:f.selected_boundary(k) for k in far}
    def outer_boundary(k):
        if k == 0: return 0
        if k == f.ranges: return n
        wanted = f.ranges-k
        return selected[wanted] if wanted in selected else boundaries[wanted-1]
    out += [Sibling(outer_boundary(s.start),outer_boundary(s.end),s.left) for s in outer]
    return out


def direct(n,index,mode,flat_limit=8):
    work = Work()
    out = mmb_path(n,index,work) if mode == 'flat' else nested_path(n,index,flat_limit,work)
    work.outputs = len(out)
    start,end = index,index+1
    for sibling in out:
        assert sibling.start < sibling.end
        if sibling.left:
            assert sibling.end == start
            start = sibling.start
        else:
            assert sibling.start == end
            end = sibling.end
    assert (start,end) == (0,n)
    return out,work


def oracle(root,index):
    out = []
    while root.size > 1:
        a,b = root.children()
        if index < b.start:
            out.append(Sibling(b.start,b.start+b.size,False)); root = a
        else:
            out.append(Sibling(a.start,a.start+a.size,True)); root = b
    return list(reversed(out))


class Tests(unittest.TestCase):
    def test_all_small_paths_and_range_masks(self):
        for n in range(1,258):
            forest = Forest(n,Work())
            groups = prior.partition(prior.peaks(n,2),2)
            self.assertEqual(forest.ranges,len(groups))
            self.assertEqual(forest.first_boundaries(len(groups)-1),
                             [g[0].start for g in reversed(groups[1:])])
            for mode,c in (('flat',8),('nested',0),('nested',8)):
                root = prior.root(n,2,mode,c)
                for index in range(n):
                    path,_ = direct(n,index,mode,c)
                    self.assertEqual(path,oracle(root,index))

    def test_large_lengths_and_small_recencies(self):
        rows = []
        rng = random.Random(19092026)
        for bits in (16,32,64,128,256,512,1024):
            sizes = [(1 << bits)-1, 1 << bits, (1 << bits)+1,
                     3*(1 << (bits-1))-1, (1 << bits)+rng.getrandbits(bits)]
            for n in sizes:
                for mode,c in (('flat',8),('nested',0),('nested',8)):
                    root = prior.root(n,2,mode,c)
                    for r in sorted({1,2,3,8,256,65536,n//2,n}):
                        if r > n: continue
                        path,work = direct(n,n-r,mode,c)
                        self.assertEqual(path,oracle(root,n-r))
                        logarithm = r.bit_length()
                        self.assertLessEqual(work.peak_probes+work.boundary_probes+work.outputs,20*logarithm+32)
                        self.assertLessEqual(work.selection_probes,n.bit_length().bit_length())
                        self.assertLessEqual(work.far_selects,1)
                        rows.append({'bits':n.bit_length(),'n':str(n),'recency':str(r),'mode':mode,
                                     'flat_limit':c,'siblings':len(path),'peak_probes':work.peak_probes,
                                     'boundary_probes':work.boundary_probes,
                                     'selection_probes':work.selection_probes,'far_selects':work.far_selects})
        (HERE/'results.json').write_text(json.dumps(rows,indent=2)+'\n')

    def test_a_recent_query_can_need_a_far_range_boundary(self):
        # The outer input count is R=3*2^k; its last range spans 2^k inputs.
        # Selecting the matching source boundary by a linear scan would grow
        # with log(n) even though the requested source record is the latest.
        for k in range(2,9):
            ranges = 3*(1 << k)
            n = 2*((1 << (2*ranges))-1)//3-1
            self.assertEqual(Forest(n,Work()).ranges,ranges)
            for c in (0,8):
                path,work = direct(n,n-1,'nested',c)
                self.assertEqual(path,oracle(prior.root(n,2,'nested',c),n-1))
                self.assertEqual(work.far_selects,1)
                self.assertLessEqual(work.boundary_probes,3)


if __name__ == '__main__':
    unittest.main()
