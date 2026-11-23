"""Compare the complete certified-layout optimizer DAGs and allocations under three independent constructions."""

import argparse
import gc
from hashlib import sha256
import json
import os
from pathlib import Path
from random import Random
import resource
from statistics import median
from struct import pack
import subprocess
import sys
from time import perf_counter,process_time
import tracemalloc

from ct_balance_log import route
import external_prefix_caps as caps
import two_axis_layout as direct
from two_axis_extrema import MergeTraining,RangeTraining,_Rectangles


ROOT=Path('tmp/two-axis-extrema-2026-11-23')
CAPSULES=Path('tmp/two-axis-layout-2026-11-23')
ALGORITHMS={'members':direct.Training,'range':RangeTraining,'meld':MergeTraining}


def comb(n):
    if not 1<=n<=256:raise ValueError('opposing 256-bit hash comb requires 1..256 points')
    names={1<<i:b'A'*i+b'B' for i in range(n)}
    dates={1<<i:(1<<(i%31))|(1<<((7*i+23)%199)) for i in range(n)}
    return names,dates,n*8,dict(trace='opposing synthetic coordinates',actual_hash_preimages=False)


def source(case,width,bits):
    if case=='comb':return comb(width)
    from check_named_prefix_patricia import AREA
    f=CAPSULES/f'{case}{width}.input';wire=f.read_bytes()
    calendar,pairs,events,issuer,signed,policy,raw=caps.decode(wire);names=dict(pairs);activity={}
    expected=json.loads((AREA/(case+str(calendar[-1]))/'results.json').read_bytes())
    if not (all(route(v)==k for k,v in names.items()) and expected['signed_prefix']==raw.hex()
            and expected['calendars'][str(width)]['original_raw_plus_native_map_stream_sha256']==issuer):
        raise ValueError('different genuine layout training source')
    for e,keys in enumerate(events):
        for k in keys:activity[k]=activity.get(k,0)|(1<<e)
    return names,activity,bits,dict(records=calendar[-1],releases=len(calendar),signed_size=signed,raw=raw.hex(),
        original_native=issuer,policy=policy.hex(),capsule_sha256=sha256(wire).hexdigest())


def tree_hash(root):
    h=sha256();pending=[root]
    while pending:
        v=pending.pop()
        if v is None:h.update(b'E');continue
        if type(v) is int:h.update(b'L'+v.to_bytes(32,'big'));continue
        axis,bit,a,b=v;h.update(b'F'+pack('>BH',axis,bit));pending.extend((b,a))
    return h.hexdigest()


def dag_hash(t):
    h=sha256()
    for c in t.cells:
        m=c.dates.to_bytes((c.dates.bit_length()+7)//8,'big')
        h.update(pack('>QQIIIII',c.cost,c.count,c.height,c.min_height,c.choice,c.birth,len(m)))
        h.update(m);h.update(c.key.to_bytes(32,'big'));h.update(bytes([len(c.options)]))
        for axis,bit,l,r,tariff in c.options:h.update(pack('>BHIIQ',axis,bit,l,r,tariff))
    return h.hexdigest()


def outcomes(t):
    heights=() if t.root is None else (t.cells[t.root].min_height,t.hash_height)
    choices={}
    for cap in (None,*heights):
        fitted=t.best(cap);choices[str(cap)]=(fitted.cost,fitted.height,tree_hash(fitted.tree),fitted.work['cap_states'])
    for axis in (0,1):
        rr=t.round_robin(axis);choices['round'+str(axis)]=(rr.cost,rr.height,tree_hash(rr.tree))
    return choices


def tests():
    rng=Random(129331);rects=fits=0
    for n in range(1,13):
        permutation=list(range(n));rng.shuffle(permutation);r=_Rectangles(permutation)
        for x in range(n):
            for z in range(x,n):
                for a in range(n):
                    for b in range(a,n):
                        pts=[(j,permutation[j]) for j in range(x,z+1) if a<=permutation[j]<=b]
                        value,number=r.clip(x,z,a,b)
                        assert len(pts)==number
                        expect=(min(j for j,k in pts),max(j for j,k in pts),min(k for j,k in pts),max(k for j,k in pts)) if pts else None
                        assert value==expect;rects+=1
    for n in range(34):
        for bits in (0,5,8,13,64):
            names={17*i+rng.randrange(15):bytes([64+rng.randrange(4),63+rng.randrange(8)])+str(i).encode() for i in range(n)}
            dates={k:rng.randrange(1,256) for k in names}
            for installed in (False,True):
                if installed and dates:dates[min(dates)]=0
                a,b,c=[cls(names,dates,bits,preinstalled=installed) for cls in ALGORITHMS.values()]
                assert a.cells==b.cells==c.cells and outcomes(a)==outcomes(b)==outcomes(c)
                assert a.work['states']<=b.work['canonical_state_bound']
                if a.root is not None:
                    for h in range(a.cells[a.root].min_height,a.cells[a.root].height+1):
                        assert a.best(h).tree==b.best(h).tree==c.best(h).tree
                fits+=1
    for n in (1,3,8,16,32):
        names,dates,bits,_=comb(n);a,b,c=[cls(names,dates,bits) for cls in ALGORITHMS.values()]
        assert a.cells==b.cells==c.cells and len(a.cells)==n*(n+1)//2
        assert a.work['element_visits']==n*(n+1)*(n+2)//6
        assert c.work['terminal_nodes']+c.work['mixed_melds']==len(a.cells)
    print(rects,'brute rank rectangles;',fits,'complete reference DAGs and exact-cap choices; five exact comb identities')


def child(case,width,bits,algorithm,memory):
    names,dates,bits,provenance=source(case,width,bits);gc.collect()
    measure=ALGORITHMS[algorithm];timing={}
    if algorithm=='members':
        # The direct builder finishes its preprocessing after computing the two coordinate depths.
        old=direct.depths;calls=0
        def mark(values,indices):
            nonlocal calls
            result=old(values,indices);calls+=1
            if calls==2:timing['pre_end']=process_time()
            return result
        direct.depths=mark
        class Timed(direct.Training):
            def _price(self,levels):
                timing['price_start']=process_time()
                return super()._price(levels)
        measure=Timed
    if memory:tracemalloc.start()
    prior=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    initial=process_time();wall=perf_counter();t=measure(names,dates,bits);cpu=process_time()-initial;sec=perf_counter()-wall
    allocated=tracemalloc.get_traced_memory() if memory else None
    if memory:tracemalloc.stop()
    peak=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    now=process_time();result=outcomes(t);choice_cpu=process_time()-now
    if timing:
        pre=timing['pre_end']-initial;structure=timing['price_start']-timing['pre_end'];price=cpu-pre-structure
    else:pre=t.work.get('preprocess_cpu',0);structure=t.work.get('structural_cpu',0);price=t.work.get('pricing_cpu',0)
    print(json.dumps(dict(algorithm=algorithm,source=provenance,bits=bits,cpu=cpu,wall=sec,preprocess=pre,
        structural=structure,pricing=price,rss_before_kib=prior,rss_peak_kib=peak,traced_bytes=allocated,
        choose_audit_cpu=choice_cpu,choices=result,dag=dag_hash(t),work=t.work)))


def benchmark(case,width,bits,repeats,memory,core):
    if core not in os.sched_getaffinity(0):core=min(os.sched_getaffinity(0))
    folder=ROOT/(case+str(width)+'-'+str(bits));folder.mkdir(exist_ok=True,parents=True)
    raw={k:[] for k in ALGORITHMS};traced={};order=list(ALGORITHMS);gold=None;outcome=None
    for j in range(repeats+int(memory)):
        for a in order[j%3:]+order[:j%3]:
            args=['taskset','-c',str(core),sys.executable,Path(__file__).resolve(),'child',case,str(width),'--bits',str(bits),'--method',a]
            if j==repeats:args.append('--memory')
            run=subprocess.run(args,capture_output=True,check=True);row=json.loads(run.stdout)
            if gold is None:gold=row['dag'];outcome=row['choices']
            if gold!=row['dag'] or row['choices']!=outcome:raise ValueError('complete graph, tie or constrained fit changed')
            if j==repeats:traced[a]=row['traced_bytes']
            else:raw[a].append(row)
    report=dict(case=case,width=width,bits=next(iter(raw.values()))[0]['bits'],core=core,repetitions=repeats,
                source=raw['members'][0]['source'],dag=gold,choices=outcome,algorithms={})
    for a,rows in raw.items():
        report['algorithms'][a]={k:median(r[k] for r in rows) for k in (
            'cpu','wall','preprocess','structural','pricing','rss_before_kib','rss_peak_kib','choose_audit_cpu')}
        report['algorithms'][a].update(traced=traced.get(a),fit_cpus=[r['cpu'] for r in rows],work=rows[0]['work'])
    (folder/'verified.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,width,'states',raw['members'][0]['work']['states'],'visits',raw['members'][0]['work']['element_visits'],
          'fit',[(a,round(v['cpu'],4),v['rss_peak_kib'],v['traced']) for a,v in report['algorithms'].items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('test','bench','child'))
    p.add_argument('case',nargs='?',choices=('go','sabre','argon','comb'));p.add_argument('width',nargs='?',type=int,default=0)
    p.add_argument('--bits',type=int,default=256);p.add_argument('--method',choices=tuple(ALGORITHMS))
    p.add_argument('--repeats',type=int,default=3);p.add_argument('--memory',action='store_true');p.add_argument('--core',type=int,default=63)
    a=p.parse_args()
    if a.action=='test':tests()
    elif a.action=='child':child(a.case,a.width,a.bits,a.method,a.memory)
    else:benchmark(a.case,a.width,a.bits,a.repeats,a.memory,a.core)
