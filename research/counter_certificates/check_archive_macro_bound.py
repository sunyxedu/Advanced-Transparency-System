"""Check exact microtree cold costs, their entropy ranks and the worst-leaf version of a lifespan bound."""

from itertools import product
import json
from collections import Counter

from archive_lifetime_bound import local_budget,worst_case_bounds
from check_archive_lifetime_bound import trees
from check_native_archive_cover import reversed_index


def inspect(t,cache,weights):
    def data(node):
        if type(node) is int:
            return 1,0,[0],0
        a,u,wa,ca=data(node[0])
        b,v,wb,cb=data(node[1])
        stored=node in cache
        return a+b,0 if stored else 1+u+v,[*(x+v for x in wa),*(x+u for x in wb)],ca+cb+(weights[a+b] if stored else 0)
    def expand(node):
        if type(node) is int:
            return {node:0}
        edges=[]
        def spine(x,depth):
            if type(x) is int or x in cache:
                edges.append((x,depth))
            else:
                spine(x[0],depth+1);spine(x[1],depth+1)
        spine(node[0],1);spine(node[1],1)
        degree=len(edges)
        ordered=sorted(degree-1-d for _,d in edges)
        assert all(i+1<=2*(c+1) for i,c in enumerate(ordered))
        output={}
        for c,d in edges:
            for i,t in expand(c).items():
                output[i]=degree-1-d+t
        return output
    _,_,w,s=data(t)
    assert w==list(expand(t).values())
    return max(w),s


def run():
    checks=0
    for n in range(2,9):
        weights=[0 if s<=2 else s%5+1 for s in range(n+1)]
        table={}
        for tree in trees(0,n):
            inner=[]
            todo=list(tree)
            while todo:
                t=todo.pop()
                if type(t) is tuple:
                    inner.append(t);todo.extend(t)
            for bits in range(1<<len(inner)):
                cache={v for j,v in enumerate(inner) if bits>>j&1}
                w,s=inspect(tree,cache,weights)
                table[w]=min(table.get(w,s),s)
                checks+=1
        for limit in range(n):
            assert local_budget(weights,limit)[n]==min(s for w,s in table.items() if w<=limit)
    costs=[]
    for m,e in ((8,4),(16,16),(32,16),(64,32),(128,64)):
        old=list(range(0,2*m,2))
        seq=[2*reversed_index(i,m.bit_length()-1)+1 for i in range(m)]
        heads=[tuple(sorted(old+seq[:i*m//e])) for i in range(e+1)]
        late=heads[(e+1)//2:]
        free={1,2,3,*map(len,heads)}
        prices=worst_case_bounds(late,free,(0,1,2,3,4,6,8,16))
        costs.append(dict(old=m,releases=e,all_shapes=prices))
    return dict(actual_trees_and_caches=checks,lower_bounds=costs)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
