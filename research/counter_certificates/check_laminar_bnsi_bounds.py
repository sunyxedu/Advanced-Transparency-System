"""Audit laminar repair against the BNSI peelable-set bound and every disjoint ordinary MDS partition."""

from functools import lru_cache
from fractions import Fraction
from itertools import combinations,product
import json
from random import Random


def subsets(v):
    s=v
    while s:
        yield s;s=(s-1)&v
    yield 0


def maximal(family):
    return [v for v in family if not any(v!=w and v&w==v for w in family)]


def construction(budgets):
    allocated={};witness={}
    for v,d in sorted(budgets.items(),key=lambda row:row[0].bit_count()):
        desc=[u for u in allocated if v&u==u]
        def deficiency(x):return x.bit_count()-sum(allocated[u] for u in desc if x&u)
        chosen=max((x for x in subsets(v) if x.bit_count()<=d),key=deficiency)
        allocated[v]=deficiency(chosen)
        disjoint=maximal([u for u in desc if not u&chosen])
        witness[v]=chosen|sum(witness[u] for u in disjoint)
        assert witness[v].bit_count()==allocated[v]+sum(allocated[u] for u in desc)
    return allocated,sum(witness[u] for u in maximal(budgets))


def generalized_bmax(n,budgets):
    """Directly test that the induced coordinate set contains no BNSI stopping set, without assuming a tree."""
    detectable=[False]+[any(0<(x&v).bit_count()<=d for v,d in budgets.items()) for x in range(1,1<<n)]
    collections=[w for w in range(1<<n) if all(x==0 or detectable[x] for x in subsets(w))]
    return max(w.bit_count() for w in collections),set(collections)


def disjoint_mds(n,budgets):
    """Allow every disjoint partition and its best single sufficient ordinary MDS block per part."""
    def cost(c):
        k=c.bit_count()
        return max((min(k,k-(v&c).bit_count()+d) for v,d in budgets.items() if d and v&c),default=0)
    costs={c:cost(c) for c in range(1,1<<n)}
    @lru_cache(None)
    def minimum(left):
        if not left:return 0,()
        first=left&-left;options=[]
        for c in subsets(left):
            if c&first:
                other,partition=minimum(left^c)
                options.append((costs[c]+other,(c,*partition)))
        return min(options)
    return minimum((1<<n)-1)


def rank(rows,p):
    basis={}
    for row in rows:
        v=list(row)
        for i in sorted(basis):
            if v[i]:
                factor=v[i]
                v=[(x-factor*y)%p for x,y in zip(v,basis[i])]
        i=next((j for j,x in enumerate(v) if x),None)
        if i is not None:basis[i]=[x*pow(v[i],-1,p)%p for x in v]
    return len(basis)


def verify_matrix(n,budgets,matrix,p):
    for v,d in budgets.items():
        available=[row for support,row in matrix if support&v==support]
        for cols in subsets(v):
            if 0<cols.bit_count()<=d:
                ids=[i for i in range(n) if cols>>i&1]
                if rank(([row[i] for i in ids] for row in available),p)!=len(ids):return False
    return True


def certify(n,budgets,*,test_matrix=False):
    paid,w=construction(budgets)
    Bmax,sets=generalized_bmax(n,budgets)
    assert w in sets and w.bit_count()==Bmax==sum(paid.values())
    # Every nonempty subset <=d must have enough row neighbors, as required by Hall.
    for v,d in budgets.items():
        for s in subsets(v):
            if s.bit_count()<=d:
                assert sum(k for u,k in paid.items() if u&v==u and u&s)>=s.bit_count()
    partition,_=disjoint_mds(n,budgets);assert Bmax<=partition
    common=all(budgets[c]>=min(c.bit_count(),d) for v,d in budgets.items() for c in maximal([u for u in budgets if u!=v and u&v==u]))
    if common:
        atoms=sum(min(d,(v^sum(maximal([u for u in budgets if u!=v and u&v==u]))).bit_count()) for v,d in budgets.items())
        assert partition==Bmax==atoms
    rounds=0
    if test_matrix:
        rng=Random(71822+sum(v*(d+1) for v,d in budgets.items()));p=65537
        for rounds in range(1,11):
            matrix=[(v,[rng.randrange(1,p) if v>>i&1 else 0 for i in range(n)]) for v,t in paid.items() for _ in range(t)]
            if verify_matrix(n,budgets,matrix,p):break
        else:raise AssertionError('no independently checked candidate matrix')
    return Bmax,partition,common,rounds


def rounding():
    from laminar_window_repair import Demand
    from rounded_laminar_plan import RoundedPlan
    rng=Random(7491);checked=grouped=large=0
    for n in range(2,11):
        for _ in range(25):
            work=[(0,n)];intervals=[]
            while work:
                a,b=work.pop();intervals.append((a,b))
                if b-a>1 and rng.randrange(4):
                    split=rng.randrange(a+1,b);work.extend(((a,split),(split,b)))
            ds=[Demand(a,b,rng.randrange(b-a+1),rng.randrange(b-a+1)) for a,b in intervals]
            masks={(1<<d.hi)-(1<<d.lo):d.radius for d in ds}
            exact,_=generalized_bmax(n,masks)
            for tol in (Fraction(1,3),Fraction(1)):
                approx=RoundedPlan(n,ds,tol)
                assert approx.lower<=exact<=approx.total<=(1+tol)*exact
                rows={(1<<b)-(1<<a):v for (a,b),v in approx.installed.items()}
                for v,d in masks.items():
                    assert all(sum(t for u,t in rows.items() if u&v==u and u&s)>=s.bit_count()
                               for s in subsets(v) if s.bit_count()<=d)
                checked+=1;grouped+=approx.scale>1
    # Oracle is exponential only in the number of binary-encoded items, never in their huge integer values.
    for _ in range(45):
        values=[rng.randrange(1<<100,1<<105) for _ in range(rng.randrange(3,10))]
        A=rng.randrange(1,sum(values)+1);sums={0}
        for v in values:sums.update(v+s for s in tuple(sums))
        if rng.randrange(2):A=rng.choice(sorted(sums-{0}))
        exact=2*sum(values)+2*(A-min(abs(A-s) for s in sums))
        ds=[];p=0
        for v in values:
            ds.append(Demand(p,p+4*v,0,v));p+=4*v
        ds.append(Demand(0,p,0,2*A))
        v=RoundedPlan(p,ds,Fraction(1,7))
        assert v.lower<=exact<=v.total<=Fraction(8,7)*exact and v.maximum_dp_count<=7*len(values)
        large+=1
    return dict(independent_small_bmax_and_all_Hall_checks=checked,nonunit_scales=grouped,
                exact_subset_sum_large_binary_instances=large)


def run():
    count=strict=monotone=matrices=0;max_gap=0;tries=0
    for n in (2,3,4):
        root=(1<<n)-1;proper=[v for v in range(1,root) if v.bit_count()>1]
        for mask in range(1<<len(proper)):
            family=[v for i,v in enumerate(proper) if mask>>i&1]+[root]
            if any(a&b not in (0,a,b) for a,b in combinations(family,2)):continue
            for ds in product(*(range(1,v.bit_count()+1) for v in family)):
                lo,up,mono,_=certify(n,dict(zip(family,ds)));count+=1;strict+=lo<up;monotone+=mono;max_gap=max(max_gap,up-lo)
    rng=Random(20261123)
    for _ in range(480):
        n=rng.randint(3,8);root=(1<<n)-1;order=list(range(1,root));rng.shuffle(order);family=[root]
        for v in order:
            if all(v&u in (0,v,u) for u in family) and rng.randrange(3)==0:family.append(v)
        ds={v:rng.randrange(v.bit_count()+1) for v in family}
        lo,up,mono,r=certify(n,ds,test_matrix=True);count+=1;strict+=lo<up;monotone+=mono;max_gap=max(max_gap,up-lo)
        matrices+=1;tries=max(tries,r)
    needs={7:1,56:1,63:2};lo,up,_,_=certify(6,needs)
    example=[(7,[1,1,1,0,0,0]),(56,[0,0,0,1,1,1]),(63,[0,1,2,0,1,2])]
    assert (lo,up)==(3,4) and verify_matrix(6,needs,example,3)
    need_error={31:2,992:2,1023:4};even_lo,even_up,_,_=certify(10,need_error,test_matrix=True)
    return dict(all_instances=count,monotone_or_uniform_atom_equalities=monotone,strictly_better_than_disjoint_mds=strict,rounding=rounding(),
                largest_tested_gap=max_gap,finite_matrices_fully_verified=matrices,most_draws=tries,
                branching_f3_examples=dict(represented_data=6,optimal=lo,disjoint_mds=up),
                all_unknown_substitutions_example=dict(represented_data=10,root_errors=2,child_errors=1,optimal=even_lo,disjoint_mds=even_up))


if __name__=='__main__':print(json.dumps(run(),sort_keys=True))
