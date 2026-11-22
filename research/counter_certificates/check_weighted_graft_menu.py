"""Check weighted cutoff prices and every attainable batch optimum against direct alphabetic enumeration."""

from functools import cache
from itertools import product
import json
from random import Random

import weighted_graft_menu as menu


@cache
def trees(a,b):
    if a+1==b:
        return (a,)
    return tuple((x,y) for s in range(a+1,b) for x in trees(a,s) for y in trees(s,b))


def shape(node):
    return tuple(map(shape,node.children)) if node.children else node.start


def marginals(tree,seeds,c):
    if type(tree) is int:
        return [seeds[tree]]
    a,b=(marginals(n,seeds,c) for n in tree)
    values=sorted(a+b,reverse=True)
    values[0]+=c
    return values


def run():
    rng=Random(303)
    shapes=terms=keys=0
    for n in range(1,8):
        for _ in range(25):
            c=rng.choice((1,2,3,4))
            heights=[rng.randrange(0,15) for _ in range(n)]
            roots,prices=menu.fixed_menu(heights,c)
            base=[sum(max(0,h-t) for h in heights) for t in range(len(prices))]
            all_profiles=[marginals(tree,heights,c) for tree in trees(0,n)]
            for t,(root,price) in enumerate(zip(roots,prices,strict=True)):
                expected=min(sum(max(0,v-t) for v in p) for p in all_profiles)
                assert price==menu.excess(root,t,c)==expected-base[t]
                terms+=1
            chosen=[marginals(shape(t),heights,c) for t in roots]
            for k in range(1,n+1):
                true=min(sum(v[:k]) for v in all_profiles)
                assert true==min(k*t+base[t]+p for t,p in enumerate(prices))
                assert true==min(sum(v[:k]) for v in chosen)
                keys+=1
            shapes+=len(all_profiles)
    queue_checks=0
    for n in range(1,120):
        ws=[1<<rng.randrange(10) for _ in range(n)]
        q=menu.Window()
        for w in ws:
            q.push(menu.step(w))
        for i in range(n):
            extent=0
            for w in ws[i:]:
                extent=(extent+w-1)//w*w+w
            assert q.extent()==extent
            q.pop()
            queue_checks+=1
    return dict(independent_shapes=shapes,positive_part_minima=terms,all_k_minima=keys,queue_intervals=queue_checks)


if __name__=='__main__':
    print(json.dumps(run(),sort_keys=True))
