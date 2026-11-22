"""Exhaustively price tiny shared predecessor-chain schedules against the independent integer optimizer."""

from itertools import product
from random import Random

from ct_cold_disclosure import TreeHash
import extended_successor as ex
from single_successor_index import Index
from successor_replay_optimum import cost,solve


def plans(n,required):
    must={j for a,b in required for j in range(a,b)}
    gaps={a for a,b in required if a==b}
    for edges in range(1<<n):
        if any(not edges>>j&1 for j in must):continue
        active={x for j in range(n) if edges>>j&1 for x in (j,j+1)}|gaps
        choices=sorted(set(range(n+1))-active)
        for mask in range(1<<len(choices)):
            opened=active|{j for i,j in enumerate(choices) if mask>>i&1}
            groups=[];j=0
            while j<=n:
                if j not in opened:j+=1;continue
                a=j
                while edges>>j&1:j+=1
                groups.append((a,j));j+=1
            yield groups


def main():
    rng=Random(177);checked=0;feasible=0
    for t in range(24):
        n=rng.randrange(2,8);raw=[bytes([t,i]) for i in range(n)]
        ps=sorted(rng.sample([(k,p) for p in range(n) for k in range(2)],rng.randrange(1,min(5,2*n)+1)))
        a=Index([(k,p,TreeHash.leaf(raw[p])) for k,p in ps])
        asks={}
        for k in range(3):
            qs=[]
            for _ in range(2):
                x,y=sorted((rng.randrange(n+1),rng.randrange(n+1)))
                qs.append((x,y,bool(rng.randrange(2))))
            asks[k]=qs
        problem=ex.Instance(a,asks,n,{0:TreeHash.leaf(raw[0])} if t%2 else {})
        ks=sorted(problem.mandatory);best={v:None for v in (0,3)}
        for sets in product(*(list(plans(len(a.by_key[k]),problem.mandatory[k])) for k in ks)):
            p=dict(zip(ks,sets,strict=True))
            for weight in best:
                packet,count=ex.make(problem,p,raw,hash_price=weight)
                price=cost(count,problem,weight)
                expect=ex.read(len(ps),len(a.names),a.occ.root(),a.term.root(),asks,n,problem.known,packet)
                for k,qs in asks.items():
                    for lo,hi,last in qs:
                        correct=[(i,raw[i]) for name,i in ps if name==k and lo<=i<hi]
                        assert expect[k,lo,hi,last]==tuple(correct[-1:] if last else correct)
                if best[weight] is None or price<best[weight]:best[weight]=price
            feasible+=1
        for weight,value in best.items():
            p,stats=solve(problem,hash_price=weight)
            packet,count=ex.make(problem,p,raw,hash_price=weight)
            assert stats['optimal'] and stats['score']==value==cost(count,problem,weight),(t,weight,p,stats,value,count)
            compact,_=ex.make(problem,p,raw,compact=True,hash_price=weight)
            assert ex.read(len(ps),len(a.names),a.occ.root(),a.term.root(),asks,n,problem.known,packet)==ex.read(len(ps),len(a.names),a.occ.root(),a.term.root(),asks,n,problem.known,compact)
            checked+=1
    # Every local optimum cuts at the demanded one-event window/gap. Joint replay
    # borrows a shared digest and shares the chronological proof paths.
    raw=[bytes([p]) for p in range(10)]
    rows=[(1,0),(1,4),(1,5),(1,7),(3,0),(3,3),(3,5),(3,6)]
    ix=Index([(k,p,TreeHash.leaf(raw[p])) for k,p in rows])
    tasks={1:[(4,5,False)],3:[(2,3,False)]}
    problem=ex.Instance(ix,tasks,10,{})
    options=[list(plans(len(ix.by_key[k]),problem.mandatory[k])) for k in tasks]
    alone=[]
    for k,pp in zip(tasks,options,strict=True):
        local=ex.Instance(ix,{k:tasks[k]},10,{})
        prices=[cost(ex.make(local,{k:choice},raw)[1],local,0) for choice in pp]
        alone.append([v for v,score in zip(pp,prices,strict=True) if score==min(prices)])
    def price(candidates):
        return min(cost(ex.make(problem,dict(zip(tasks,schedule,strict=True)),raw)[1],problem,0)
                   for schedule in product(*candidates))
    independent,global_best=price(alone),price(options)
    assert (independent,global_best)==(173,112) and len(options[0])*len(options[1])==1512
    winning,stats=solve(problem);assert stats['optimal'] and stats['score']==global_best
    encoded,_=ex.make(problem,winning,raw)
    values=ex.read(len(rows),2,ix.occ.root(),ix.term.root(),tasks,10,{},encoded)
    assert values[1,4,5,False]==((4,raw[4]),) and values[3,2,3,False]==()
    external=[(p,k) for k,p in rows if k==1]
    partial=ex.Instance(ix,{3:tasks[3]},10,{p:TreeHash.leaf(raw[p]) for p,k in external})
    plan,stats=solve(partial,external=external)
    _,actual=ex.make(partial,plan,raw,outside=external)
    assert stats['optimal'] and cost(actual,partial,0)==stats['score']==min(
        cost(ex.make(partial,{3:pp},raw,outside=external)[1],partial,0) for pp in options[1])
    print(checked,'random exact tariff checks,',feasible,'random plans,',1512,
          'exhaustive shared plans. Independent versus joint tariff',independent,global_best)



if __name__=='__main__':main()
