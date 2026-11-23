"""Check every forced answer and deliberate ambiguity against all feasible small original assignments."""

from collections import Counter
from random import Random
from anonymous_margin_index import Anonymous
from check_margin_inference import fixture,candidates
from packed_digit_runs import require


def compressed(values):
    runs=[]
    for i,q in enumerate(values):
        if not q:continue
        if runs and runs[-1][1:]==(i,q):runs[-1]=(runs[-1][0],i+1,q)
        else:runs.append((i,i+1,q))
    return runs


def main():
    rng=Random(6121);checked=0;unknown=0
    for _ in range(190):
        n=rng.randrange(2,8)
        data=[tuple(i for i in range(n) if rng.getrandbits(1)) for _ in range(rng.randrange(1,5))]
        for ext in (True,False):
            scope,actual=fixture(data,n,ext);possible=list(candidates(scope))
            kinds=sorted((*h,m) for h,m in Counter(scope.unknown.values()).items())
            solver=Anonymous(n,compressed(scope.cols),kinds);labels,stats=solver.solve()
            solver.install(*labels)
            for k,patt in scope.unknown.items():
                for l in range(n+1):
                    for h in range(l,n+1):
                        full={tuple(p for p in other[k] if l<=p<h) for other in possible}
                        for last in (False,True):
                            answers={r[-1:] if last else r for r in full}
                            want=next(iter(answers)) if len(answers)==1 else None
                            assert solver.answer(patt,l,h,last=last)==want
                            checked+=1;unknown+=want is None
    wide=1<<40
    table=Anonymous(wide,[(2,wide-2,1)],[(2,wide-2,1,wide-4)])
    labels,stats=table.solve();table.install(*labels)
    assert len(table.widths)==3 and table.answer(table.rows[0],2,3) is None
    print(checked,'historical answers;',unknown,'proper ambiguities; trillion-slot implicit support in',len(table.widths),'columns')


if __name__=='__main__':main()
