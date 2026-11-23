"""A value-independent minimum cut trades original posting-root words against shared missing raw hashes."""

from collections import defaultdict

from compact_manifest_projection import Pool
from ct_balance_log import route
from monotone_graph import Reader
import nested_postings as native
from packed_digit_runs import require
from rank_envelope_batch import Closure


def layout(bounds,chosen,labels,records,questions,pins):
    windows=defaultdict(list)
    for _,_,_,name,lo,hi,_,_ in questions:
        windows[name].append((lo,hi))
    frames={}
    required={}
    for i in sorted(chosen):
        names=defaultdict(list)
        for p in range(bounds[i],bounds[i+1]):
            for name in labels[p]:
                names[name].append(p)
        frames[i]=[]
        for name in sorted(names):
            positions=tuple(names[name])
            frames[i].append((route(name),positions))
            first,last=positions[0],positions[-1]
            forced=len(positions)<=2 or len(positions)==last-first+1
            interior=any(max(lo,first+1)<min(hi,last) for lo,hi in windows.get(name,()))
            required[positions]=required.get(positions,False) or (not forced and interior)
    groups=sorted(required)
    given=set(records)
    if 1 in pins:
        given.add(0)
    missing=sorted({p for values in groups for p in values if p not in given})
    model=Closure()
    root_id={g:model.node(-1) for g in groups}
    hash_id={p:model.node(1) for p in missing}
    for g in groups:
        if required[g]:
            model.fixed.append((root_id[g],True))
        for p in g:
            if p in hash_id:
                model.arcs.append((root_id[g],hash_id[p]))
    score,selected=model.solve(())
    derive={g for g,i in root_id.items() if selected[i]}
    hidden=[p for p,i in hash_id.items() if selected[i]]
    opaque=[g for g in groups if g not in derive]
    require(len(hidden)+len(opaque)==len(groups)+score,'incorrect conditional native root tariff')
    # Only genuine, fully rebuilt occurrence nodes independently authenticate delivered row bytes.
    bind_raw=set(records)-{p for g in derive for p in g}
    return frames,hidden,opaque,bind_raw


def values(bounds,chosen,labels,records,questions,pins,payload,material=None):
    frames,hidden,opaque,bind_raw=layout(bounds,chosen,labels,records,questions,pins)
    if material is None:
        r=Reader(payload)
        obtain=lambda key:r.take(32)
    else:
        def obtain(key):
            value=material(key)
            payload.extend(value)
            return value
    other={p:obtain(p) for p in hidden}
    if 1 in pins and 0 not in records:
        other[0]=pins[1]
    pool=Pool([],records,other)
    refs={g:native.Ref(g[0],g[-1],len(g),obtain(g)) for g in opaque}
    if material is None:
        r.done()
    result={}
    for i,groups in frames.items():
        result[i]=[]
        for k,g in groups:
            if g not in refs:
                refs[g]=pool.ref(g)
            result[i].append((k,refs[g]))
    return result,pool.nodes,{x for p in bind_raw for x in (p,p+1) if x},dict(hash_words=len(hidden),root_words=len(opaque))
