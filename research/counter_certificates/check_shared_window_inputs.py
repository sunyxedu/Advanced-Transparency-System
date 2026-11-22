"""Verify arbitrary size pins and reject wrong raw roots using real RFC hashing."""

from random import Random

from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory, split_size
import shared_window_inputs as raw


def run():
    rng = Random(227332)
    cases = rejected = 0
    for n in (*range(1,19),33,73):
        tree = Directory(TreeHash,True)
        rows = [rng.randbytes(13) for _ in range(n)]
        for value in rows:
            tree.append_leaf(TreeHash.leaf(value))
        for _ in range(70):
            pins = {p:tree.at(p).root for p in range(n+1) if rng.randrange(3)}
            cert = {p:tree.at(p).root for p in {0,n,n//3,2*n//3}}
            values = {p:row for p,row in enumerate(rows) if rng.randrange(2)}
            packet = raw.produce(tree,pins,cert,values)
            raw.verify(pins,cert,values,packet)
            cases += 1
            if pins:
                wrong = dict(pins)
                p = rng.choice(sorted(wrong))
                wrong[p] = bytes([wrong[p][0]^1]) + wrong[p][1:]
                try:
                    raw.verify(wrong,cert,values,packet)
                except ValueError:
                    rejected += 1
                else:
                    raise AssertionError("accepted an altered original tree")
    return cases,rejected


def all_shapes():
    def nodes(start,size):
        result = {(start,size)}
        if size>1:
            w=split_size(size)
            result.update(nodes(start,w),nodes(start+w,size-w))
        return result
    count=0
    for n in range(1,13):
        trees={i:nodes(0,i) for i in range(1,n+1)}
        for mask in range(1<<(n-1)):
            stops=[i for i in range(1,n) if mask>>(i-1)&1]+[n]
            admitted = {(a,w) for a,w in trees[n] if all(a>=t or a+w<=t and (a,w) in trees[t] for t in stops)}
            maximal = {(a,w) for a,w in admitted if not any((b,v)!=(a,w) and b<=a and a+w<=b+v for b,v in admitted)}
            assert raw.common_cells(stops) == sorted(maximal)
            count+=1
    return count


if __name__ == "__main__":
    print(run(), all_shapes())
