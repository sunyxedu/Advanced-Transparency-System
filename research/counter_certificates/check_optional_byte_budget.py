"""Screen optional full-vs-projected rows on the same signed source and actual whole-log transport."""

import argparse
from base64 import b64decode
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
import zlib

import zstandard

from build_byte_row_projection import ROOT,run
from byte_row_projection import delivery,encode_plan,prepare
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from partial_wasm_guard import ROOT as GUARDS
from rank_integer_flow import SparseClosure
from shared_window_service import read_questions
import shared_window_codec as codec
import shared_window_genesis as genesis


def price_token(v):
    # Content-keyed standalone dictionary tariff. A standard prefixed base64 digest is encoded
    # in binary. Other chunks can use a raw or independent DEFLATE representation.
    if v.startswith(b'h1:'):
        try:
            h=b64decode(v[3:],validate=True)
            if len(h)==32:return 32
        except ValueError:pass
    return min(len(v),len(zlib.compress(v,6)))


class Costs:
    def __init__(self,raw,plans,protected):
        self.owners=defaultdict(set);self.tokens=[];self.work=[];self.charge=[];self.protected=protected
        for i,(row,plan) in enumerate(zip(raw,plans,strict=True)):
            ts={row[a:b] for a,b,_ in plan};self.tokens.append(ts)
            for t in ts:self.owners[t].add(i)
            hidden=sum(b-a for a,b,_ in plan);desc=len(encode_plan(len(row),plan))
            # Work is only a ranking surrogate; every final choice is really executed by the pinned guest.
            self.work.append(max(1,(96+4*len(row)+8*hidden+40*len(plan)+desc)//128))
            self.charge.append(33+desc//32)
        self.benefit={t:price_token(t) for t,ids in self.owners.items() if not ids.intersection(protected)}
        self.scores=[(sum(self.benefit.get(t,0)/len(self.owners[t]) for t in ts)-c)/w
                     for ts,c,w in zip(self.tokens,self.charge,self.work,strict=True)]
        self.order=sorted((i for i in range(len(raw)) if i not in protected),key=lambda i:(-self.scores[i],i))
        self.model=SparseClosure();self.cache={};self.scale=16
        for c in self.charge:self.model.node(self.scale*c)
        for v,price in self.benefit.items():
            token=self.model.node(-self.scale*price)
            self.model.arcs.extend((token,i) for i in self.owners[v])
        self.model.fixed.extend((i,False) for i in protected)

    def lprice(self,penalty):
        if penalty not in self.cache:
            costs=self.model.costs.copy()
            for i,w in enumerate(self.work):costs[i]+=penalty*w
            _,solution=self.model.solve((),costs)
            self.cache[penalty]={i for i in self.order if solution[i]}
        return self.cache[penalty]

    def relaxed(self,k):
        lo,hi=0,1024
        while lo<hi:
            middle=(lo+hi)//2
            if len(self.lprice(middle))>k:lo=middle+1
            else:hi=middle
        core=self.lprice(lo);require(len(core)<=k,'penalty bound did not reach this partial-row budget')
        filled=set(core)
        for i in self.order:
            if len(filled)==k:break
            filled.add(i)
        return filled,dict(penalty=lo,exact_relaxed_rows=len(core))

    def tiled(self,k):
        order=sorted(self.order);tiles=[order[j:j+64] for j in range(0,len(order),64)]
        tiles.sort(key=lambda t:(-sum(self.scores[i] for i in t)/len(t),t[0]))
        return set([i for tile in tiles for i in tile][:k])

    def estimate(self,ids):
        tokens=set().union(*(self.tokens[i] for i in ids)) if ids else set()
        return sum(self.benefit[t] for t in tokens if t in self.benefit and self.owners[t]<=ids)-sum(self.charge[i] for i in ids)


def load_original():
    base=Path('tmp/go-scaled-direct-2026-11-22');d=ROOT/'go49152';n=49152
    _,raw,_=genesis.unpack((base/'installed.wire').read_bytes(),n)
    plans=caps.decode((GUARDS/'byte-planner/go49152.cbor').read_bytes());labels=caps.decode((base/'native-labels.cbor').read_bytes())
    signal=transport((d/'tip-single.projection').read_bytes())[1];dates=caps.decode((d/'local-tip-single/dates').read_bytes())
    positions=defaultdict(list)
    for p,ks in enumerate(labels):
        for k in set(ks):positions[k].append(p)
    protected={0};requests={};answers={}
    for key in ('tip-single','mixed-256','previous-210'):
        qs=read_questions(codec.decode((base/key/'request').read_bytes()));want=[];picked=set()
        for _,_,_,name,lo,hi,latest,_ in qs:
            ps=[p for p in positions[name] if lo<=p<hi];ps=ps[-1:] if latest else ps
            picked.update(ps);want.append(tuple((p,raw[p]) for p in ps))
        require([sha256(caps.encode(ans)).digest() for ans in want]==caps.decode((base/key/'golden').read_bytes()),'different actual original-window answers')
        protected.update(picked);requests[key]=qs;answers[key]=picked
    return d,raw,plans,signal,dates,protected,requests,answers


def main(budgets):
    d,raw,plans,signal,dates,protected,qs,picked=load_original();bank=d/'budget';bank.mkdir(exist_ok=True)
    costs=Costs(raw,plans,protected);eligible=sorted(set(range(len(raw)))-protected)
    literal=json.loads((d/'execute-prices.json').read_bytes())['cases']['tip-single']['full_literal']
    record=bank/'screen.json';results=json.loads(record.read_bytes()) if record.exists() else {}
    for k in budgets:
        require(0<k<=len(eligible),'bad selective publication budget');start=perf_counter();rel,dual=costs.relaxed(k)
        sets={'chronological':set(eligible[:k]),'fractional-density':set(costs.order[:k]),'tiles':costs.tiled(k),'relaxed-core':rel}
        attempts={};ranking=[]
        for which,ids in sets.items():
            prepared=prepare(raw,[p if i in ids else [] for i,p in enumerate(plans)],dates)
            obj=delivery(prepared,raw,len(raw),picked['tip-single'],dates,qs['tip-single'],signal,b'')
            quick=b'RZ1'+zstandard.ZstdCompressor(level=12).compress(caps.encode(obj))
            ranking.append((len(quick),which));attempts[which]=dict(zstd12=len(quick),dictionary_net_saving=costs.estimate(ids))
        _,which=min(ranking);ids=sets[which];chosen=prepare(raw,[p if i in ids else [] for i,p in enumerate(plans)],dates)
        obj=delivery(chosen,raw,len(raw),picked['tip-single'],dates,qs['tip-single'],signal,b'')
        for other in ('mixed-256','previous-210'):
            require(delivery(chosen,raw,len(raw),picked[other],dates,qs[other],signal,b'')==obj,'workload mix requires different original disclosure')
        packet,codec_used=best_transport(obj);job=bank/(str(k)+'.job')
        job.write_bytes(chosen.job);job.with_suffix('.journal').write_bytes(chosen.journal);run(job,'execute')
        (bank/(str(k)+'.warm')).write_bytes(packet);(bank/(str(k)+'.indices')).write_bytes(caps.encode(sorted(ids)))
        results[str(k)]=dict(rows=k,chosen=which,modeled_lagrangian=dual,actual_quick_controls=attempts,raw_bytes=literal,
             projected_without_receipt=len(packet),break_even_credential=literal-len(packet),codec=codec_used,
             unsealed=True,checked_job=chosen.work,measured_execution=json.loads(job.with_suffix('.execute.json').read_bytes())['stdout'].strip(),
             seconds=perf_counter()-start,excluded_output_rows=len(protected))
        record.write_text(json.dumps(results,indent=2)+'\n')
        print(k,which,len(packet),literal-len(packet),results[str(k)]['measured_execution'],flush=True)


if __name__=='__main__':
    a=argparse.ArgumentParser(description=__doc__);a.add_argument('budgets',type=int,nargs='*',default=[1024,2048,4096,8192]);args=a.parse_args();main(args.budgets)
