"""Exact duplicate-window, negative-only, shared chronological state, and altered bound checks."""

from copy import deepcopy
from hashlib import sha256

from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from grouped_incidence_avl import GENESIS
from grouped_incidence_neighbors import epoch
from multikey_incidence_directory import grouped_write,grouped_read
from packed_digit_runs import require


class Locations:
    def __init__(self,table):self.table=table
    def for_row(self,row):return self.table[row.name]


def run():
    raw=[b"zero",b"one",b"two",b"three",b"four",b"five"]
    ps={b"a":[1,3],b"b":[1,3],b"c":[1,5]}
    code=Locations(ps)
    source=[(k,[(p,TreeHash.leaf(raw[p])) for p in v]) for k,v in ps.items()]
    pin,tree,_,_=epoch(GENESIS,source,stage=1)
    qs=[(b"a",0,6,False),(b"a",0,6,False),(b"b",0,6,True),(b"c",0,2,False),(b"cc",1,2,False)]
    forms=[];wire,answers,used,_=grouped_write(code,pin,tree,len(raw),qs,post_options=forms)
    require(len(forms)==2 and forms[1][3]["shared_equal_roots"]==1,"the actual equal native roots were not recognized")
    gold=[[[p,raw[p]] for p in v] for v in answers];bodies=[raw[p] for p in used]
    base=decode(wire)[:-1]
    for post,*_ in forms:
        actual,got=grouped_read(pin,len(raw),qs,encode([*base,post]),bodies)
        require(actual==gold and got==used,"wrong aggregate authenticated data")
    wrong=deepcopy(forms[1][0]);wrong[1][0]=[2,0]
    try:grouped_read(pin,len(raw),qs,encode([*base,wrong]),bodies)
    except (ValueError,TypeError,IndexError):pass
    else:raise ValueError("accepted a false native POST alias")
    for qs in ([],[(b"a",0,0,True)],[(b"aa",0,6,False),(b"zz",0,6,True)],[(b"d",1,1,False),(b"b",5,6,False)]):
        wire,answers,used,_=grouped_write(code,pin,tree,len(raw),qs)
        got,returned=grouped_read(pin,len(raw),qs,wire,[])
        require(not used and not returned and got==[[] for _ in qs],"wrong empty or absent historical range")
    print("exact duplicate and equal-POST checks passed")


if __name__=="__main__":run()
