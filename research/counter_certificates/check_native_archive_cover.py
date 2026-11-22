"""Independent native-expression cache optima on the bit-reversal publication trace."""

import json
from hashlib import sha256

from ct_cold_disclosure import TreeHash
from native_archive_cover import Requests
from rank_page_cover import split_size


def reversed_index(i,h):
    return int(f"{i:0{h}b}"[::-1],2) if h else 0


def trace(m,e,shape):
    h=m.bit_length()-1
    order=[2*i for i in range(m)]+[2*reversed_index(i,h)+1 for i in range(m)]
    entries={i:TreeHash.leaf(i.to_bytes(4,"big")) for i in order}
    children={}
    sizes={v:1 for v in entries.values()}
    def join(a,b):
        key=TreeHash.join(a,b)
        assert children.setdefault(key,(a,b))==(a,b)
        sizes[key]=sizes[a]+sizes[b]
        return key
    def rfc(keys):
        if len(keys)==1:
            return entries[keys[0]]
        cut=split_size(len(keys))
        return join(rfc(keys[:cut]),rfc(keys[cut:]))
    def slab(keys):
        live=set(keys)
        items=[join(entries[2*i],entries[2*i+1]) if 2*i+1 in live else entries[2*i] for i in range(m)]
        while len(items)>1:
            items=[join(a,b) for a,b in zip(items[::2],items[1::2],strict=True)]
        return items[0]
    raw=set(entries.values())
    # Grant every native chronological expression ever produced at any prefix, including the original root.
    def collect(root,out):
        if root not in out:
            out.add(root)
            if root in children:
                for x in children[root]:
                    collect(x,out)
    for i in range(1,2*m+1):
        collect(rfc(order[:i]),raw)
    heads=[(slab if shape=="slab" else rfc)(sorted(order[:n])) for n in range(m,2*m+1,m//e)]
    free=raw|set(heads)
    proofs=[]
    def enumerate_paths(root,siblings):
        if root in children:
            a,b=children[root]
            enumerate_paths(a,(*siblings,b))
            enumerate_paths(b,(*siblings,a))
        else:
            proofs.append(siblings)
    for root in heads:
        enumerate_paths(root,())
    return Requests(children,free,proofs)


def independent(model,mask):
    cache=model.free|{v for i,v in enumerate(model.terms) if mask>>i&1}
    def compute(root):
        if root in cache or root not in model.children:
            return 0
        return 1+sum(compute(v) for v in model.children[root])
    return [sum(compute(v) for v in q) for q in model.proofs]


def main():
    reports=[]
    for m,e in ((4,2),(8,4),(16,4),(32,8)):
        for shape in ('slab','rfc'):
            model=trace(m,e,shape)
            base=independent(model,0)
            assert base==model.costs(0)
            for t in sorted({0,1,2,4,max(base)}):
                answer=model.optimize(t,integer=m<=16)
                candidate=answer.pop('mask')
                assert independent(model,candidate)==model.costs(candidate)
                if len(model.terms)<=16:
                    n,_=model.brute(t)
                    assert answer['lower']<=n<=answer['upper']
                    answer['brute_optimum']=n
                reports.append(dict(old=m,releases=e,shape=shape,all_native_queries=len(model.proofs),candidates=len(model.terms),
                                    permitted=t,**answer))
    print(json.dumps(reports,sort_keys=True))


if __name__=='__main__':
    main()
