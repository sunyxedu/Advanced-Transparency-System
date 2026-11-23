"""A value-independent minimum cut trades original posting-root words against shared missing raw hashes."""

from collections import defaultdict
from bisect import bisect_right

from compact_manifest_projection import Pool
from ct_balance_log import route
from monotone_graph import Reader
import nested_postings as native
from packed_digit_runs import require
from mixed_bipartite_words import cover


def named_groups(bounds,chosen,labels):
    dates={i:defaultdict(list) for i in sorted(chosen)}
    for p in sorted(labels):
        i=bisect_right(bounds,p)-1
        require(i in dates,'label outside selected frame')
        for name in labels[p]:
            dates[i][name].append(p)
    return {i:[(name,tuple(rows[name])) for name in sorted(rows)] for i,rows in dates.items()}


def layout(bounds,chosen,labels,records,questions,pins):
    windows=defaultdict(list)
    for _,_,_,name,lo,hi,_,_ in questions:
        windows[name].append((lo,hi))
    frames={}
    required={}
    for i,groups in named_groups(bounds,chosen,labels).items():
        frames[i]=[]
        for name,positions in groups:
            frames[i].append((route(name),positions))
            first,last=positions[0],positions[-1]
            forced=len(positions)<=2 or len(positions)==last-first+1
            interior=any(max(lo,first+1)<min(hi,last) for lo,hi in windows.get(name,()))
            required[positions]=required.get(positions,False) or (not forced and interior)
    groups=sorted(required)
    given=set(records)
    if 1 in pins:
        given.add(0)
    forced={p for g in groups if required[g] for p in g if p not in given}
    missing=sorted({p for g in groups for p in g if p not in given and p not in forced})
    index={p:i for i,p in enumerate(missing)}
    optional=[g for g in groups if not required[g]]
    adjacency=[[index[p] for p in g if p in index] for g in optional]
    cover_left,cover_right,_=cover(adjacency,len(missing))
    hidden=sorted(forced|{missing[i] for i in cover_right})
    opaque=[g for i,g in enumerate(optional) if i in cover_left]
    derive=set(groups)-set(opaque)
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
