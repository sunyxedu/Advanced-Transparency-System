"""Exhaust permitted original proof frontiers and compare empty-window answers across every feasible matrix."""

from random import Random
from check_margin_inference import candidates,fixture,proof_rows,subtree_options
from margin_native_frontier import optimal,verify,wire_optimum,decode_hint,encode_hint
from margin_native_cut import minimum
from margin_tie_opening import read


def brute(scope,trees,key,lo,hi):
    variations=list(candidates(scope));relevant=[]
    for alt in variations:
        sets={k:tuple(sorted([*ps,*(p for a,b in scope.fixed.get(k,()) for p in range(a,b))]))
              for k,ps in alt.items()}
        if any(lo<=p<hi for p in sets[key]):relevant.append(sets)
    if not relevant:return 0
    menus=[]
    for k in scope.unknown:
        root=trees[k].root
        choices={0:0}
        for witness in subtree_options(root):
            if witness[0]!=2:continue
            frontier=read(root.ref,{},witness);eliminated=0
            for j,alt in enumerate(relevant):
                for piece in frontier:
                    candidates_in=[p for p in alt[k] if piece.first<=p<=piece.last]
                    if (len(candidates_in)!=piece.count or candidates_in[0]!=piece.first or candidates_in[-1]!=piece.last):
                        eliminated|=1<<j;break
            choices[eliminated]=min(choices.get(eliminated,len(witness)),len(witness))
        menus.append(choices.items())
    scores={0:0}
    for items in menus:
        new={}
        for required,old in scores.items():
            for mask,price in items:
                state=required|mask;new[state]=min(old+price,new.get(state,float('inf')))
        scores=new
    return scores[(1<<len(relevant))-1]


def strict(h):
    u=1<<h;middle=list(range(11,2*u+11,2))
    outside=4*u+20
    x=(0,*range(outside,outside+2*(2*u-1),2))
    y=tuple([*middle,*range(outside+1,outside+1+2*u,2)])
    data=[x,y];n=max(x[-1],y[-1])+1
    scope,actual=fixture(data,n);trees=proof_rows(data)
    lo,hi=middle[0],middle[-1]+1
    result=optimal(scope,trees,0,lo,hi)
    simpler=minimum(scope,actual,0,range(lo,hi),proof_trees=trees)
    assert result.cost==115 and set(result.packets)=={1}
    return dict(u=u,optimal=result.cost,ordinary_target=result.direct,positive_frontiers=simpler.cost)


def main():
    rng=Random(247);cases=0;packet_cases=0
    for _ in range(300):
        n=rng.randrange(5,9);D=rng.randint(2,4)
        values=[tuple(i for i in range(n) if rng.getrandbits(1)) for _ in range(D)]
        scope,truth=fixture(values,n);trees=proof_rows(values)
        if not truth:continue
        k=rng.choice(tuple(truth));a,b,r=scope.unknown[k]
        gaps=[p for p in range(a,b) if p not in truth[k]]
        if not gaps:continue
        lo=rng.choice(gaps);hi=lo+1
        while hi in gaps and rng.getrandbits(1):hi+=1
        best=optimal(scope,trees,k,lo,hi)
        assert best.cost==brute(scope,trees,k,lo,hi);cases+=1
        if packet_cases<35 and n<=7:
            from itertools import product
            real=wire_optimum(scope,trees,k,lo,hi);roots={r:tr.root.ref for r,tr in trees.items()}
            assert decode_hint(n,lo,hi,real.hint)==real.columns
            verify(scope.fanout,roots,k,lo,hi,real.columns,real.packets)
            menus=[[b'',*(w for w in subtree_options(trees[r].root) if w[0]==2)] for r in scope.unknown]
            minimum=float('inf')
            for combo in product(*menus):
                packets={r:w for r,w in zip(scope.unknown,combo,strict=True) if w}
                cost=len(packets)+sum(map(len,packets.values()))
                if cost>=minimum:continue
                for mask in range(1<<n):
                    J=[p for p in range(n) if mask>>p&1]
                    if not set(range(lo,hi))<=set(J):continue
                    try:verify(scope.fanout,roots,k,lo,hi,J,packets)
                    except ValueError:continue
                    modes=['bits','runs','include','exclude']
                    if J==list(range(lo,hi)):modes.append('default')
                    minimum=min(minimum,cost+min(len(encode_hint(n,lo,hi,J,m)) for m in modes))
            assert real.cost==minimum;packet_cases+=1
    print(cases,'independent all-frontier optima;',packet_cases,'complete priced cut programs;',
          [strict(h) for h in (3,4,6,8)])


if __name__=='__main__':main()
