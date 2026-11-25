"""Stress sparse laminar primal/dual pricing, and the exact all-tier queue bounds on real binary hash trees."""

from hashlib import sha256
from random import Random
import json

from packed_digit_runs import require
from raw_rfc_lifetimes import RawPlan,perfect_address,suffix_address
from raw_rfc_query_tie import level_frontier,select
from raw_rfc_query_prices import Prices
from rfc_catalog_query import inclusion_path,consistency_path


def all_native(p,records,kept):
    def test(epoch,metric):
        n=p.dates[epoch];dp=Prices(p,kept,records,metric)
        class Direct:
            def __init__(self):self.n=n;self.seen=set();self.total=0
            def word(self,id):
                if id in self.seen:return
                self.seen.add(id)
                if id in kept or id in p.pin_ids:return
                children=p.operands(id)
                if metric=="hashes":self.total+=1
                elif metric=="sha_blocks":
                    self.total+=(2 if children else (len(records[p._first[id]])+73)//64)
                elif not children:self.total+=len(records[p._first[id]])
                for j in children:self.word(j)
            def subroot(self,a,w):
                index=(p.perfect_count+p.spine_starts[epoch]+suffix_address(n,a,w) if w&(w-1) else
                       perfect_address(a+w,w.bit_length()-1))
                self.word(p.canon[index]);return p.values[index]
        point=consistent=0
        for i in range(n):
            d=Direct();inclusion_path(d,i);point=max(point,d.total)
        for j in range(n+1):
            d=Direct();consistency_path(d,j);consistent=max(consistent,d.total)
        require(dp.inclusion_worst(epoch)[0]==point and dp.consistency_worst(epoch)[0]==consistent,
                "independent all-request maxima differ")
        return 2*n+1
    return sum(test(i,metric) for i in range(len(p.dates)) for metric in ("hashes","sha_blocks","extra_raw_bytes"))


def run():
    rng=Random(1787);counter=nonconvex=certs=critical=0
    for i in range(170):
        n=rng.randrange(12,81);alphabet=[bytes([k]) for k in range(rng.randrange(1,5))]
        period=rng.randrange(1,9);seed=rng.choices(alphabet,k=period)
        rows=([seed[k%period] for k in range(n)] if i%3 else rng.choices(alphabet,k=n))
        dates=sorted({n,*rng.sample(range(1,n),rng.randrange(1,min(35,n-1)))})
        p=RawPlan(rows,dates)
        if any(a is None for k,_,a,b,rs in p.native_terms() if k not in p.pin_ids):nonconvex+=1
        for cap in [[rng.randrange(v+1) for v in p.active_counts()],
                    [rng.randrange(max(1,len(set(rows))+1))]*len(dates)]:
            s=p.solve(cap,method="sweep");f=p.solve(cap,method="flow")
            require(len(s.kept)==len(f.kept),"independent laminar optimizers disagree")
            for score in (s,f):
                days=set(score.certificate)
                covered=sum(1 for j,_,_,_,rs in p.native_terms() if j not in p.pin_ids and
                            any(any(a<=t<=b for t in days) for a,b in rs))
                require(covered-sum(cap[t] for t in days)==len(score.kept),"bad independently recomputed dual")
            tied=level_frontier(p,cap,s)
            for h in range(1,n.bit_length()+1):
                best=select(p,cap,s,cheap_width=1<<h)
                require(sum(tied.omitted_per_height[h:])==best.expensive_omitted,"incorrect layered secondary objective")
            certs+=1
    for n in range(3,67):
        raw=[f"original-{k}/".encode()+b"x"*(k%9*23) for k in range(n)]
        dates=sorted({n,n-1, max(1,n//2),max(1,n-3)})
        p=RawPlan(raw,dates);activity=p.active_counts()
        for amount in [1,min(11,max(activity)),max(activity)//2,max(activity)-max(1,n//5)]:
            cap=[amount]*len(dates);best=p.solve(cap);sol=level_frontier(p,cap,best)
            K=sum(j<p.perfect_count for j in sol.kept)
            w=1<<max(1,((2*n+K)//(K+1)-1).bit_length());h=w.bit_length()-1
            drop=sum(sol.omitted_per_height[h:]);maxs=max(sol.missing_nonperfect)
            require(drop<=maxs,"unbounded coarse omitted tiers")
            if drop:
                critical+=1
                missing=[i for ids in p.perfect_groups.values() for i in ids if i not in sol.kept and p.span_size(i)>=w]
                require(all(n-dates[max(0,p.birth[j]-1)]<=maxs or p.birth[j]==0 for j in missing),
                        "missing coarse native terms too early")
            dp=Prices(p,sol.kept,raw,"hashes")
            require(all(max(dp.inclusion_worst(i)[0],dp.consistency_worst(i)[0])<=8*w+4*maxs+3
                        for i in range(len(dates))),"untrue uniform native tier bound")
            if n<=29:counter+=all_native(p,raw,sol.kept)
    print(json.dumps(dict(repeated_histories=170,actually_nonconvex=nonconvex,flow_sweep_and_external_date_checks=certs,
                          brute_force_single_inclusion_or_consistency_tariffs=counter,nonzero_coarse_examples=critical)))


if __name__=="__main__":run()
