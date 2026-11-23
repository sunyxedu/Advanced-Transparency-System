"""Check output-sensitive complete, last, missing, and single-term answers on all feasible small rank classes."""

from random import Random
from check_margin_inference import fixture,proof_rows
from margin_components import components
from margin_report import exceptions,Index,strict_counts
from margin_tie_opening import prove,read


def main():
    rng=Random(8395);windows=proofs=0
    for n in range(2,20):
        for _ in range(7):
            data=[tuple(i for i in range(n) if rng.random()<rng.choice((.18,.68,.95))) for k in range(6)]
            trees=proof_rows(data)
            for ext in (False,True):
                scope,actual=fixture(data,n,ext)
                a,b,_=components(scope,actual);patch=exceptions(scope,a,b,actual)
                idx=Index(scope,a,b,patch);counts,_=strict_counts(scope,a,b)
                for k,ps in patch.items():
                    _,t,z=counts[k];value=z<=t-z;want=dict.fromkeys(ps,value)
                    packet=prove(trees[k].root,want);read(trees[k].root.ref,want,packet);proofs+=1
                    if ps:
                        alt=want.copy();alt[ps[0]]=not value
                        try:read(trees[k].root.ref,alt,packet)
                        except ValueError:pass
                        else:raise AssertionError('wrong sign accepted')
                for k in range(len(data)+1):
                    p=data[k] if k<len(data) else ()
                    for l in range(n+1):
                        for h in range(l,n+1):
                            want=tuple(i for i in p if l<=i<h)
                            assert idx.read(k,l,h)==want
                            assert idx.read(k,l,h,True)==want[-1:]
                            windows+=2
    print(windows,'old range answers,',proofs,'independently read tied native openings')


if __name__=='__main__':main()
