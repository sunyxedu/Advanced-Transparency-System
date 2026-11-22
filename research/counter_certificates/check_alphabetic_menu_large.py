"""Price all positive batch sizes and actual detached responses on the same original authenticated Go trace."""

import argparse
from bisect import bisect_left
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace
import sys

import alphabetic_layout_menu as menu
import alphabetic_source as service
import check_alphabetic_large as source_check
import check_scaled_go_trace as previous
from ct_balance_log import route
import external_prefix_caps as caps
import rank_envelope_batch as rank
from scaled_go_direct_source import CALENDAR,original
from scaled_go_rank_control import group_queries
import shared_window_codec as codec
from shared_window_service import read_questions
import weighted_group_dictionary as keyed
import weighted_occurrence_profile as tariff


@contextmanager
def sha_meter():
    here=Path(__file__).resolve().parent
    real=sha256
    modules=[m for m in tuple(sys.modules.values()) if getattr(m,'sha256',None) is real
             and getattr(m,'__file__',None) and Path(m.__file__).resolve().parent==here]
    counter={'calls':0,'blocks':0,'input_bytes':0}
    class Hasher:
        def __init__(self,data=b'',**kw):
            self.hasher=real(data,**kw)
            self.size=len(data)
        def update(self,data):
            self.hasher.update(data)
            self.size+=len(data)
        def digest(self):
            counter['calls']+=1
            counter['input_bytes']+=self.size
            counter['blocks']+=(self.size+72)//64
            return self.hasher.digest()
    try:
        for m in modules:
            m.sha256=Hasher
        yield counter
    finally:
        for m in modules:
            m.sha256=real


def all_batches(archive,facts,bank,size):
    heights,base=tariff.key_histories(archive.roots,facts)
    assert heights==[3*archive.heights[k]+3 for k in archive.keys]
    start=perf_counter()
    cat=archive.menu
    prep=perf_counter()-start
    xs=tariff.positive_parts(base)
    joint=[p+(xs[j] if j<len(xs) else 0) for j,p in enumerate(cat.prices)]
    n=sum(root.ref.count for root in archive.roots.values())
    ks=range(1,n+1)
    best=tariff.costs(joint,ks)
    candidates={'balanced':None,'weighted':archive.weighted}
    candidates.update({str(i):cat.at(i) for i in range(len(cat.ids))})
    reports={}
    reached=[10**30]*n
    for label,node in candidates.items():
        values=tariff.costs(tariff.positive_parts(base+tariff.outer(heights,node)),ks)
        delta=[v-opt for v,opt in zip(values,best,strict=True)]
        assert min(delta)>=0
        reports[label]=dict(max_excess=max(delta),attaining_k=delta.index(max(delta))+1,attains_optimum=delta.count(0),
                            worst_single=values[0],all_leaves=values[-1])
        if label.isdecimal():
            reached=[min(a,b) for a,b in zip(reached,values,strict=True)]
    assert reached==best
    native={}
    for k in archive.keys:
        times,parts=bank.versions[k]
        native[k]=parts[bisect_left(times,size+1)-1].history
    native_h,native_gates=tariff.key_histories(native,facts)
    index=CALENDAR.index(size)+1
    native_gates.update(tariff.outer([],bank.native[index],patricia=dict(zip(sorted(native),native_h,strict=True))))
    actual=tariff.costs(tariff.positive_parts(native_gates),ks)
    delta=[v-opt for v,opt in zip(actual,best,strict=True)]
    assert min(delta)>=0
    reports['native-patricia-mmb-with-same-key-tag']=dict(max_excess=max(delta),attaining_k=delta.index(max(delta))+1,
                                                           attains_optimum=delta.count(0),worst_single=actual[0],all_leaves=actual[-1])
    return dict(occurrences=n,keys=len(heights),thresholds=len(cat.tiers),unique_menus=len(cat.ids),cover=cat.cover_stats,
                native_menu_joins=len(cat.joins),independent_each_root_joins=len(cat.ids)*(len(heights)-1),
                construction_seconds=prep,branches=reports)


def warm(archive,views,cover,tree,raw,requests,gold):
    jobs,pins,queries=group_queries(views,cover,requests)
    qs={route(k).to_bytes(32,'big'):v for k,v in jobs.items()}
    names=[int.from_bytes(k,'big') for k in qs]
    edge,program,_=service.build_proof(tree.at(archive.size),raw,archive,qs,pins,rank.Tariff(),False)
    options={'balanced':(False,edge,archive.directory.root()),'weighted':(True,archive.opening(names,weighted=True),keyed.root(archive.weighted))}
    cat=archive.menu
    menu_root=cat.tree.root()
    for i in range(len(cat.ids)):
        options[str(i)]=(True,archive.opening(names,layout_index=i),keyed.root(cat.at(i)))
    prices={}
    for name,(weighted,opening,root) in options.items():
        index=int(name) if name.isdecimal() else None
        tag=b'ASwarm03' if index is not None else b'ASwarm02' if weighted else b'ASwarm01'
        proof=[cat.opening(index),opening] if index is not None else opening
        wire,_=codec.encode([tag,cover,proof,program])
        _,_,w,body=codec.decode(wire)
        with sha_meter() as counts:
            predicate=None
            if index is not None:
                path,w=w
                predicate=lambda value:menu.check(menu_root,len(cat.ids),path,value)
            data,_=service.read_proof(archive.size,len(archive.keys),root,qs,pins,w,body,weighted,predicate)
        answers=[data[route(k).to_bytes(32,'big'),size,lo,hi,last] for k,size,lo,hi,last in queries]
        assert all(sha256(caps.encode(a)).digest()==h for a,h in zip(answers,gold,strict=True))
        cached=(len(codec.encode([tag,cover,[index,opening],program])[0]) if index is not None else len(wire))
        prices[name]=dict(response=len(wire),if_all_roots_cached=cached,**counts)
    return prices


def run(src,prior,out,prune=False):
    rows,tree,labels,bank,views,_,_=previous.build(src,save=False)
    trust,_,_,_,_,_,_=original()
    checked=json.loads((prior/'summary.json').read_text())
    assert checked['application_held_sizes']==[0,16,20,128] and checked['source_records']==len(rows)==49152
    out.mkdir(parents=True,exist_ok=True)
    data={}
    for sid,baseline in checked['indices'].items():
        cover=int(sid)
        archive=service.Publisher(SimpleNamespace(trust=trust,views={'ordinary':[views[i] for i in range(cover+1)]},raw=rows,labels=labels),
                                  minimize_menu=prune)
        facts,roots=source_check.source_oracle(trust,rows,labels,CALENDAR[:cover])
        assert (archive.directory.root(),keyed.root(archive.weighted))==roots
        assert [h.hex() for h in roots]==[baseline['balanced_root'],baseline['alphabetic_root']]
        metrics=all_batches(archive,facts,bank,archive.size)
        reports={}
        for name,cases in checked['workloads'].items():
            if sid not in cases:
                continue
            q=read_questions(codec.decode((src/name/'request').read_bytes()))
            golden=caps.decode((src/name/'golden').read_bytes())
            reports[name]=warm(archive,views,cover,tree,rows,q,golden)
        data[sid]=dict(profile=metrics,queries=reports)
    (out/'summary.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:(d['profile']['keys'],d['profile']['unique_menus']) for k,d in data.items()}))


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for a in ('source','prior','output'):
        p.add_argument(a,type=Path)
    p.add_argument('--prune',action='store_true')
    v=p.parse_args()
    run(v.source,v.prior,v.output,v.prune)
