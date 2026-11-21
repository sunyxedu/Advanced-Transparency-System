from dataclasses import replace
from hashlib import sha256
from random import Random

from check_vindex_history import rejected
from nested_postings import Ref
from posting_page_tree import Tree,Summary,Joins,balanced


def page(i):
    return Tree(Summary(1,1,Ref(i,i,1,sha256(i.to_bytes(8,"big")).digest())),positions=(i,))


if __name__=="__main__":
    rng=Random(502)
    checks=opened=0
    for n in (1,2,3,16,65,257):
        for cut in range(n+1):
            left=balanced([page(i) for i in range(cut)])
            right=balanced([page(i) for i in range(cut,n)])
            store=Joins();root=store.concat(left,right);proof=store.finish()
            reader=Joins(proof)
            result=reader.concat(Tree(left.summary) if left else None,Tree(right.summary) if right else None)
            reader.finish()
            assert result.summary==root.summary and root.summary.ref.count==n
            checks+=1;opened+=len(proof)
    forest=[page(i) for i in range(4096)]
    while len(forest)>1:
        i=rng.randrange(len(forest)-1)
        l,r=forest[i:i+2]
        w=Joins();new=w.concat(l,r);proof=w.finish()
        reader=Joins(proof)
        assert reader.concat(Tree(l.summary),Tree(r.summary)).summary==new.summary
        reader.finish()
        if proof:
            a,b=proof[0]
            failed=Joins(((replace(a,ref=replace(a.ref,root=bytes(32))),b),*proof[1:]))
            rejected(failed.concat,Tree(l.summary),Tree(r.summary))
        forest[i:i+2]=[new]
        checks+=1;opened+=len(proof)
    assert forest[0].summary.height <= 2*(4096).bit_length()
    print("authenticated page concatenations",checks,"opened forks",opened)
