"""Exhaust alternative original incidence assignments and literal group frontiers independently of the solver."""

from hashlib import sha256
from itertools import combinations,product
from random import Random
from margin_components import components,decision,check_labels
from margin_inference import Margins,lower_quotas
from margin_native_cut import ProofTree,minimum,read_proof
from margin_type_graph import quotient,Gale
import nested_postings as native
from checkpoint_buffer import compact_ref


def fixture(data,n,extrema=True):
    rows={k:(v[0],v[-1],len(v)) for k,v in enumerate(data) if v}
    degrees=[sum(p in v for v in data) for p in range(n)]
    scope=Margins(degrees,rows,extrema=extrema)
    actual={k:tuple(p for p in data[k] if a<=p<b) for k,(a,b,_) in scope.unknown.items()}
    return scope,actual


def candidates(scope):
    keys=list(scope.unknown)
    choices=[tuple(combinations(range(a,b),q)) for a,b,q in scope.unknown.values()]
    for alt in product(*choices):
        if [sum(p in v for v in alt) for p in range(scope.n)]==scope.cols:
            yield dict(zip(keys,alt))


def proof_rows(data):
    trees={}
    for k,pp in enumerate(data):
        if pp:
            source=native.Group()
            for p in pp:source.append(native.Node.single(p,sha256(str(p).encode()).digest()))
            trees[k]=ProofTree(source.root())
    return trees


def subtree_options(node):
    yield compact_ref(node.ref)
    if node.children:
        left,right=node.children
        for l,r in product(subtree_options(left),subtree_options(right)):
            yield b'\2'+l+r


def exhaustive():
    rng=Random(619);nmodel=checks=native_cases=0
    for t in range(190):
        n=rng.randint(3,7);D=rng.randint(1,4)
        data=[tuple(i for i in range(n) if rng.getrandbits(1)) for _ in range(D)]
        extent=bool(t%2)
        scope,actual=fixture(data,n,extrema=extent)
        alts=list(candidates(scope))
        label,col,_=components(scope,actual)
        check_labels(scope,label,col)
        (qrow,qcol),_=quotient(scope)
        check_labels(scope,qrow,qcol)
        gale=None if extent else Gale({k:r for k,(_,_,r) in scope.unknown.items()},scope.cols)
        windows=[(a,b) for a in range(n+1) for b in range(a,n+1)]
        assert lower_quotas(scope.unknown,windows)==[
            sum(max(0,r-(b-a-max(0,min(b,h)-max(a,l)))) for a,b,r in scope.unknown.values()) for l,h in windows]
        for k in range(D):
            for p in range(n):
                possible={scope.known_one(k,p) or p in other.get(k,()) for other in alts}
                want=possible.pop() if len(possible)==1 else None
                assert decision(scope,label,col,k,p)==want==decision(scope,qrow,qcol,k,p)
                if gale is not None and k in scope.unknown:assert gale.cell(k,p)==want
        nmodel+=1
        if not actual:continue
        k=rng.choice(list(actual));a,b,_=scope.unknown[k]
        W=[p for p in range(a,b) if p not in actual[k]]
        avoid=[p for p in W if rng.getrandbits(1)] or W
        witness=minimum(scope,actual,k,avoid)
        atoms=[(r,p) for r,ps in actual.items() for p in ps]
        if len(atoms)<=12:
            prices=[]
            for size in range(len(atoms)+1):
                if any(all(not set(other[k]).intersection(avoid) for other in alts if all(p in other[r] for r,p in picked))
                       for picked in combinations(atoms,size)):
                    prices.append(size);break
            assert prices==[witness.cost];checks+=1
        if extent and len(actual)<=3 and sum(len(data[h]) for h in actual)<=14:
            trees=proof_rows(data)
            paid=minimum(scope,actual,k,avoid,proof_trees=trees)
            variants=[]
            for h in actual:
                refs={frozenset():0}
                for packet in subtree_options(trees[h].root):
                    if packet[:1]!=b'\2':continue
                    pos={(h,p) for p in read_proof(trees[h].root.ref,packet) if p in actual[h]}
                    f=frozenset(pos);refs[f]=min(refs.get(f,len(packet)),len(packet))
                variants.append(refs.items())
            best=float('inf')
            for combination in product(*variants):
                facts=set().union(*(f for f,c in combination))
                if all(not set(other[k]).intersection(avoid) for other in alts if all(p in other[r] for r,p in facts)):
                    best=min(best,sum(c for f,c in combination))
            assert paid.cost==best;native_cases+=1
    print(nmodel,'complete feasible-matrix classes,',checks,'minimum-cell cuts,',native_cases,'entire native grammar optima')


def bottleneck(h):
    u=1<<h;n=3*u+8
    # The queried gap lies strictly between the first two positive x ranks.
    w=tuple(range(3,u+3));outs=tuple(range(u+5,2*u+4))
    data=[(0,*outs),(1,w[len(w)//2],n-1),
          tuple([w[0],*w[2:-2:2],w[-1]]),tuple([w[0],*w[3:-2:2],w[-1]])]
    scope,actual=fixture(data,n)
    trees=proof_rows(data)
    facts=minimum(scope,actual,0,w)
    proof=minimum(scope,actual,0,w,proof_trees=trees)
    assert facts.cost==1 and list(facts.cells)==[1] and proof.cost==99
    return dict(positives=u,extra_cells=facts.cost,native_bytes=proof.cost,vertices=proof.graph_nodes,
                arcs=proof.graph_arcs)


if __name__=='__main__':
    exhaustive()
    print([bottleneck(h) for h in (3,5,8)])
