"""Exercise overlapping old raw heads, sparse digest-only records and original aligned release tiles."""

from random import Random
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
from rfc_source_batch import aligned_widths
import selective_genesis_raw as shared


def run():
    rng=Random(616);tree=Directory(TreeHash,True);rows=[TreeHash.leaf(bytes([i])) for i in range(127)]
    for r in rows:tree.append_leaf(r)
    sessions=0
    for n in range(1,128):
        for _ in range(4):
            selected={i:rows[i] for i in range(n) if rng.randrange(5)==0}
            cuts=sorted({n,*(rng.randrange(1,n+1) for _ in range(5))})
            pins={v:tree.at(v).root for v in [n,*(rng.randrange(n+1) for _ in range(6))]}
            wire,cut=shared.make(tree,n,cuts,pins,selected);actual=shared.read(n,cuts,pins,selected,wire)
            assert actual.root==tree.at(n).root
            lo=0
            for end in cuts:
                for w in aligned_widths(lo,end):
                    assert actual.subroot(lo,w)==tree.at(end).subroot(lo,w);lo+=w
            if wire:
                try:shared.read(n,cuts,pins,selected,bytes([wire[0]^1])+wire[1:])
                except ValueError:pass
                else:raise AssertionError('corrupted original subtree')
            sessions+=1
    print(sessions,'shared native original RFC cuts')


if __name__=='__main__':run()
