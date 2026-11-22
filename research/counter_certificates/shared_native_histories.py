"""Verify a batch of complete native BI key transcripts with shared group splits and shared raw payloads."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from functools import lru_cache

from compact_snapshot_hash import get_points,put_points
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from compact_manifest_projection import natural
import joint_binary_map as joint
from linear_belt import Topology
from monotone_graph import Reader
import nested_postings as postings
import nested_terminal as terminal
from packed_digit_runs import require
from scaled_go_rank_control import directory,restore
import shared_group_boundaries as factor
import shared_chronology_evidence as shared_raw
import shared_issuance_cover as issued
import snapshot_window_service as windows


def tasks(q):
    names=defaultdict(list)
    for _,_,_,k,lo,hi,last,_ in q:
        if lo<hi:names[k].append((lo,hi,last))
    return names


def key_positions(raw_labels):
    res=defaultdict(list)
    for i,ks in enumerate(raw_labels):
        for k in set(ks):res[k].append(i)
    return res


def choose(ends,asks,mode):
    keys=sorted(asks)
    if not keys:return {}
    near={k:bisect_left(ends,max(hi for _,hi,_ in asks[k])) for k in keys}
    if mode=='terminal':return dict.fromkeys(keys,len(ends)-1)
    if mode=='common':return dict.fromkeys(keys,max(near.values()))
    if mode=='per-key':return near
    require(isinstance(mode,dict) and set(mode)==set(keys) and
            all(near[k]<=mode[k]<len(ends) for k in keys),'insufficient original covering issuance')
    return mode


def encode_covers(covers,keys,last):
    if not keys or all(covers[k]==last for k in keys):return b''
    ids=sorted(set(covers.values()))
    if len(ids)==1:return b'\0'+varint(ids[0])
    return b'\1'+b''.join(varint(covers[k]) for k in keys)


def decode_covers(code,keys,last):
    if not code:return dict.fromkeys(keys,last)
    r=Reader(code);mode=r.number(1)
    if mode==0:res=dict.fromkeys(keys,natural(r))
    else:
        require(mode==1,'unknown native cover assignment')
        res={k:natural(r) for k in keys}
    r.done()
    require(all(i<=last for i in res.values()),'unknown native covering epoch')
    return res


def values_for(q,positions):
    ps=[]
    needed=set()
    for _,_,_,key,lo,hi,last,_ in q:
        seq=positions.get(key,())
        a,b=bisect_left(seq,lo),bisect_left(seq,hi)
        ans=seq[max(a,b-1) if last else a:b]
        ps.append(ans);needed.update(ans)
    return ps,needed


def terminal_root(groups,one,parent):
    if not groups:return None
    def perfect(start,n):
        if n==1:return one(groups[start])
        m=n//2
        return parent(perfect(start,m),perfect(start+m,m))
    def visit(node):
        if node.height is not None:return perfect(node.start,node.count)
        a,b=node.children
        return parent(visit(a),visit(b))
    return visit(Topology(len(groups)).root)


def typed_items(positions,cuts,leaves,*,eager=False):
    result={}
    atom=lru_cache(maxsize=None)(lambda p:postings.atom(p,leaves[p]))
    join=lru_cache(maxsize=None)(postings.join)
    one=lru_cache(maxsize=None)(terminal.one);parent=lru_cache(maxsize=None)(terminal.parent)
    for k,ps in positions.items():
        groups=[];acc=[];prior=-1;count=0
        for p in ps:
            group=bisect_right(cuts,p)
            if acc and prior!=group:
                groups.append(postings.fold(acc,join));acc=[];count=0
            postings.carry(count,acc,atom(p),join);count+=1;prior=group
        if acc:groups.append(postings.fold(acc,join))
        if eager:
            frontier=terminal.Frontier()
            for group in groups:frontier.append_leaf(group)
            result[k]=frontier.root
        else:result[k]=terminal_root(groups,one,parent)
    return result


def build(s,q,mode='common',*,all_positions=None):
    asks=tasks(q);ks=sorted(asks)
    ends=[v.size for v in s.views['ordinary']]
    covers=choose(ends,asks,mode)
    per=defaultdict(list)
    for k in ks:per[covers[k]].append(k)
    ids=sorted({len(ends)-1,*(x[0] for x in q),*per})
    source=s.catalogues['ordinary'].prove(ids)
    views={i:s.views['ordinary'][i] for i in ids}
    end=s.sources['ordinary'][1].state
    _,pins=windows.parameters('ordinary',s.sources['ordinary'],views,q,end.size,end.raw)
    by=all_positions if all_positions is not None else key_positions(s.labels)
    positions={k:tuple(by.get(k,())[:bisect_left(by.get(k,()),ends[covers[k]])]) for k in ks}
    answer,wanted=values_for(q,positions)
    certified={v.size:v.raw for v in views.values()}
    bridge,known=shared_raw.produce(s.tree,pins,certified,{p:s.raw[p] for p in wanted})
    pool=sorted({p for seq in positions.values() for p in seq})
    splits=factor.solve(positions,lambda k,p:bisect_right(ends,p),[v.size for v in views.values()])
    routes={k:route(k) for k in ks};paths=[]
    for i in sorted(per):
        names=per[i]
        order=sorted(routes[k] for k in names)
        cut=joint.old_cut(s.ordinary.native[i],order,0,len(order))
        paths.append(directory(cut,{routes[k]:j for j,k in enumerate(names)}))
    extra=[p for p in pool if p not in wanted and p not in known]
    body=[b'Fhistory',encode_covers(covers,ks,len(ends)-1),source,bridge,paths,
          [put_points(positions[k]) if positions[k] else b'' for k in ks],splits.wire(),
          [s.raw[p] for p in sorted(wanted)],b''.join(TreeHash.leaf(s.raw[p]) for p in extra)]
    return body,dict(expanded_keys=len(ks),occurrences=sum(map(len,positions.values())),supplied_output_bodies=len(wanted),
                     additional_hashes=len(extra),known_raw_leaves=sum(p in known for p in pool if p not in wanted),
                     paid_groups_hints=len(splits.selected),calendar_hint_bytes=len(splits.wire()),
                     claimed_positions_bytes=sum(map(len,body[5])),cover_epochs=sorted(per),candidate_full_pool=len(pool))


def read(source,q,body):
    require(type(body) is list and len(body)==9 and body[0]==b'Fhistory','wrong original full-key proof')
    _,code,opening,bridge,paths,locations,hints,records,unknown=body
    asks=tasks(q);ks=sorted(asks);last=source[1]
    covers=decode_covers(code,ks,last.index)
    per=defaultdict(list)
    for k in ks:per[covers[k]].append(k)
    ids=sorted({last.index,*(x[0] for x in q),*per})
    views=issued.verify(source,ids,opening)
    _,pins=windows.parameters('ordinary',source,views,q,last.state.size,last.state.raw)
    require(len(locations)==len(ks) and len(paths)==len(per),'unbound native key group')
    positions={}
    for k,encoded in zip(ks,locations,strict=True):
        limit=views[covers[k]].size
        require(all(hi<=limit for lo,hi,last in asks[k]),'historical key horizon beyond native root')
        r=Reader(encoded);positions[k]=tuple(get_points(r,limit,limit)) if encoded else ();r.done()
    allp=sorted({p for ps in positions.values() for p in ps})
    cuts=factor.read(allp,[v.size for v in views.values()],hints)
    output,wanted=values_for(q,positions)
    require(type(records) is list and len(records)==len(wanted) and all(type(v) is bytes for v in records),
            'missing original returned records')
    raw=dict(zip(sorted(wanted),records,strict=True))
    known=shared_raw.verify(pins,{v.size:v.raw for v in views.values()},raw,bridge)
    leaves=dict(known)
    for p,v in raw.items():
        h=TreeHash.leaf(v)
        require(leaves.setdefault(p,h)==h,'different already known original leaf')
    extra=[p for p in allp if p not in leaves]
    require(type(unknown) is bytes and len(unknown)==32*len(extra),'incomplete hidden original payload hashes')
    leaves.update((p,unknown[32*j:32*j+32]) for j,p in enumerate(extra))
    items=typed_items(positions,cuts,leaves)
    for i,path in zip(sorted(per),paths,strict=True):
        names=per[i]
        restore(path,[route(k) for k in names],[items[k] for k in names],views[i].mapping)
    return tuple(tuple((p,raw[p]) for p in seq) for seq in output)
