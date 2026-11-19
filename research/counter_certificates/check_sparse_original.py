"""Check suffix-only old-peak storage against complete standard RFC paths, including arbitrary cut shapes."""

from hashlib import sha256

from check_vindex_history import rejected
import checkpoint_manifest as cm
from ct_cold_disclosure import TreeHash
from ct_public_interval import frontier
import rfc_interval_store as sparse
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion


def run():
    raw=[j.to_bytes(4,"big") for j in range(91)]
    tree=Directory(TreeHash,True)
    for r in raw:
        tree.append_leaf(TreeHash.leaf(r))
    arrivals=extensions=0
    for n in range(1,len(raw)+1):
        cut=tree.at(n)
        for i in range(n):
            h=TreeHash.leaf(raw[i])
            path=inclusion_path(cut,i)
            verify_inclusion(n,i,h,cut.root,path)
            assert frontier(n,i,h,path)==cm.starting_peaks(tree,i+1)
            arrivals+=1
    for begin in range(0,len(raw),3):
        a=sparse.Archive(begin,cm.starting_peaks(tree,begin),raw[begin:])
        for n in range(begin,len(raw)+1):
            x,y=a.at(n),tree.at(n)
            assert x.root==y.root
            for i in range(begin,n):
                assert inclusion_path(x,i)==inclusion_path(y,i)
            for m in range(begin,n+1):
                proof=consistency_path(x,m)
                assert proof==consistency_path(y,m)
                verify_consistency(m,n,tree.at(m).root,y.root,proof)
                extensions+=1
    begin=(1<<64)-5
    peaks=tuple(sha256(i.to_bytes(2,"big")).digest() for i in range(begin.bit_count()))
    a=sparse.Archive(begin,peaks,raw[:4])
    assert a.count==(1<<64)-1
    for i in range(begin,a.count):
        verify_inclusion(a.count,i,TreeHash.leaf(raw[i-begin]),a.at(a.count).root,inclusion_path(a.at(a.count),i))
    rejected(a.at,begin-1)
    return dict(signed_tree_shape_checks=arrivals,extension_paths=extensions,last_size=a.count)


if __name__=="__main__":
    print(run())
