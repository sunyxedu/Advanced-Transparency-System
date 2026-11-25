"""Finite native check of the rare, jointly touched cold cohort under a fixed positive rate."""

from collections import Counter
from hashlib import sha256
import json
from math import log2

from incidence_merkle import word
from packed_digit_runs import require
from periodic_huffmht_control import Nodes,PackedKeys,pack


def fixture(d,s,*,period=64,rounds=24,capacity=4):
    require(d.bit_count()==s.bit_count()==1 and d//(2*s)>capacity and period>=40,'unsupported fixture')
    names=[f'key-{i:08x}'.encode() for i in range(d)]
    cold=PackedKeys()
    for name in names:cold.add(name)
    hot=set(names[:capacity])
    for name in names[:capacity]:cold.remove(name)
    selected=[cold.keys[(2*i+1)*d//(2*s)] for i in range(s)]
    f=Counter({k:1 for k in names})
    z=names[0]
    for _ in range(period):f[z]+=1
    bank=Nodes()
    values={k:bank.leaf(k,1,sha256(k).digest()) for k in cold.keys}
    first=pack([values[k] for k in cold.keys],bank)
    counts=[]
    for cycle in range(1,rounds+1):
        e=1+period+cycle*period
        f[z]+=period-1
        # Every unpromoted candidate stays in the exact-counter cold tier.
        for k in selected:
            f[k]+=1;require(20*f[k]<=e,'a selected cold row became eligible')
            values[k]=bank.leaf(k,f[k],sha256(k+word(cycle)).digest())
        before=len(bank.by_pair)
        nex=pack([values[k] for k in cold.keys],bank)
        require(nex!=first and set(selected).isdisjoint(hot),'cold update did not alter its genuine root')
        counts.append(len(bank.by_pair)-before)
        first=nex
    require(min(counts)>=s*int(log2(d//(2*s))),'private cold paths shorter than the claimed lower bound')
    m=s+period-1
    I=-(s/m)*log2(s/m)-((period-1)/m)*log2((period-1)/m)
    return dict(initial_registered=d,cold_total=d-capacity,cold_cohort=s,period=period,
                exact_rate_threshold='1/20',different_visible_cold_roots=rounds+1,
                cold_native_new_forks_per_cohort=min(counts),tail_information_bits=I,
                finite_complete_history_includes_birth_and_warmup=True)


if __name__=='__main__':
    print(json.dumps([fixture(d,8) for d in (128,1024,8192)],indent=2))
