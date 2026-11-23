"""Recover complete queried-key postings at authenticated BI or registered BG2 locations."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from copy import deepcopy
from math import prod

from certified_posting_incidence import CountingLimit,allocation,hints,ranges
import certified_incidence_service as frames
from compact_manifest_projection import Pool,put_keys
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as cbor
import joint_binary_map as joint
from monotone_graph import Reader
import nested_terminal as terminal
from packed_digit_runs import require
import rank_envelope_batch as raw_proof
import registered_window as registered
import scaled_go_rank_control as binary
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_window_service as windows
from vindex_history import uint


def _groups(s,kind,r,stop):
    if kind=='ordinary':
        tree=s.ordinary.base.index.ends.get(r)
        if tree is None:
            return
        dates,_=s.ordinary.versions[r]
        maximum=bisect_right(dates,stop)
        for part in tree.nodes:
            if part is not None and part.left is None:
                if part.start>=maximum:break
                yield part.history
    else:
        starts=s.grouped.positions.get(r,())
        for start in starts[:bisect_left(starts,stop)]:
            yield s.grouped.group_nodes[r,start]


def _slices(epochs,samples):
    ends=[0]+[bisect_right(epochs,h) for h in samples]
    return tuple(zip(ends,ends[1:]))


def _anchors(s,kind,keys,routes,samples,sizes):
    result=[]
    for e in samples:
        if not keys:
            result.append(None)
        elif kind=='ordinary':
            asked=sorted(routes)
            cut=joint.old_cut(s.ordinary.native[e],asked,0,len(asked))
            result.append(binary.directory(cut,{r:i for i,r in enumerate(routes)}))
        else:
            parts=[]
            for name in keys:
                proof=cbor.decode(registered.query(s.grouped,e,sizes[e],name,0,sizes[e],False,
                                      nearest=True,payload=lambda k,p:s.grouped.group_nodes[k,p].ref.encode()))
                if proof[1]%4!=registered.ABSENT:
                    require(len(proof)>=9 and type(proof[7]) is list,'different native grouped boundary')
                    proof[7]=None
                parts.append(proof)
            result.append(parts)
    return result


def build(s,kind,requests,*,samples=None,extra=0,style='best',max_states=1<<20):
    require(style in ('union','extrema','best') and uint(extra),'invalid native incidence budget')
    sizes=[release(kind,v)[0] for v in s.views[kind]]
    tip=len(sizes)-1
    high=max((q[5] for q in requests if q[4]<q[5]),default=0)
    target=bisect_left(sizes,high)
    samples=sorted(set([target,*(() if samples is None else samples)])) if target else []
    require(all(uint(e) and 1<=e<=tip for e in samples),'unknown historic endpoint')
    stop=sizes[samples[-1]] if samples else 0
    keys=sorted({q[3] for q in requests if q[4]<q[5]})
    routes=[route(k) for k in keys]
    require(len(set(routes))==len(keys),'colliding requested keys')
    parts=defaultdict(list);postings={}
    # Direct per-key lookup; no call to the original mapper and no iteration over other keys.
    for name,r in zip(keys,routes):
        hits=[]
        for group in _groups(s,kind,r,stop):
            e=bisect_right(sizes,group.ref.first)
            parts[e].append((r,group));hits.extend(frames._present(group))
        postings[name]=hits
    returned=frames._values(postings,requests)
    live=Pool(routes,{},{});epochs=sorted(parts)
    payload=[];radices=[];ordinals=[];hash_only=0
    for e in epochs:
        groups=parts[e]
        points=sorted({p for _,node in groups for p in frames._present(node)})
        loc={p:i for i,p in enumerate(points)}
        allkeys={r for r,_ in groups}
        options=[]
        for fenced in ([False,True] if style=='best' else [style=='extrema']):
            try:
                body,space,rank=frames._group_wire(groups,allkeys,loc,fenced,max_states)
            except CountingLimit:
                if style=='best':continue
                raise
            options.append((8*len(body)+(space.total-1).bit_length(),body,space.total,rank))
        _,body,num,rank=min(options,key=lambda x:x[0])
        keywire=varint(len(groups))+put_keys(live,[r for r,_ in groups])
        values=[s.raw[p] if p in returned else TreeHash.leaf(s.raw[p]) for p in points]
        payload.append([e,keywire,body,frames._position_wire(sizes[e-1],points,returned),values])
        radices.append(num);ordinals.append(rank);hash_only+=sum(p not in returned for p in points)
    choices=[];spaces=[]
    for a,b in _slices(epochs,samples):
        v=0
        for r,h in zip(ordinals[a:b],radices[a:b]):
            v=v*h+r
        choices.append(v);spaces.append(prod(radices[a:b]))
    caps,states=allocation(spaces,extra)
    hint=hints(choices,spaces,caps)
    ids=sorted({tip,*[q[0] for q in requests],*samples,*epochs,*[e-1 for e in epochs]})
    views={i:s.views[kind][i] for i in ids}
    _,pins=windows.parameters(kind,s.sources[kind],views,requests,sizes[-1],release(kind,views[tip])[1])
    links=bytearray()
    raw_proof._raw_packet(s.tree.at(sizes[-1]),raw_proof._params(sizes[-1],pins),(),pins,links)
    proof=[b'NPkeys01',extra,samples,s.catalogues[kind].prove(ids),bytes(links),payload,
           _anchors(s,kind,keys,routes,samples,sizes),hint]
    return proof,dict(queried_keys=len(keys),visited_groups=sum(map(len,parts.values())),sample_heads=len(samples),
                      nonempty_frames=len(epochs),hash_only_slots=hash_only,hint_bytes=len(hint),
                      hint_bits=(states-1).bit_length(),candidate_bits=[(n-1).bit_length() for n in spaces])


def _group_check(source,views,tip,e,keys,proof,prior,changed):
    require(type(proof) is list and len(proof)==len(keys),'wrong registered key boundary count')
    top=views[tip]
    view=views[e];n,h,aux=release('grouped',view)
    for name,v in zip(keys,proof):
        r=route(name)
        refs=(*prior.get(r,()),*changed.get(r,()))
        expected=tuple((ref.first,ref.encode()) for ref in refs)
        require(type(v) is list and len(v)>=2 and type(v[1]) is int,'invalid grouped boundary')
        actual=list(v)
        if v[1]%4!=registered.ABSENT:
            require(len(v)>=9 and v[7] is None,'missing grouped history anchor')
            actual[7]=[list(row) for row in expected]
        result=registered.read_units(source,(top.row_root,top.birth_root),view,
                    [e,n,h,name,0,n,False,aux],cbor.encode(actual))
        require(result==expected,'different registered key chronology')


def read(source,kind,requests,packet,*,maximum_extra=0,max_states=1<<20):
    require(type(packet) is list and len(packet)==8 and packet[0]==b'NPkeys01','wrong native sparse incidence type')
    _,extra,samples,issued_proof,links,payload,proofs,hint=packet
    tip=source[1].index
    require(uint(extra) and extra<=maximum_extra and type(samples) is list and type(payload) is list and
            type(proofs) is list and len(samples)==len(proofs) and all(uint(e) and 1<=e<=tip for e in samples)
            and samples==sorted(set(samples)),'invalid requested native checks')
    epochs=[v[0] for v in payload if type(v) is list and len(v)==5]
    require(len(epochs)==len(payload) and sorted(set(epochs))==epochs and
            all(uint(e) and samples and 1<=e<=samples[-1] for e in epochs),'invalid source group epochs')
    ids=sorted({tip,*[q[0] for q in requests],*samples,*epochs,*[e-1 for e in epochs]})
    views,_=issued.verify_with_clocks(source,ids,issued_proof)
    n,h,_=release(kind,views[tip])
    normal,pins=windows.parameters(kind,source,views,requests,n,h)
    high=max((b for _,a,b,_ in normal if a<b),default=0)
    require(not high or samples and release(kind,views[samples[-1]])[0]>=high,'unknown historical suffix')
    rr=Reader(links);raw_proof._read_raw(n,raw_proof._params(n,pins),(),pins,{},rr);rr.done()
    keys=sorted({q[3] for q in requests if q[4]<q[5]});routes=[route(k) for k in keys];active=set(routes)
    live=Pool(routes,{},{});frameset=[]
    for row in payload:
        e=row[0]
        group=frames._load_frame(*row,None,live,release(kind,views[e-1])[0],release(kind,views[e])[0],{},max_states)
        require(set(group.keys)<=active and all(ref is None for ref in group.descs),'extra key in selective opening')
        frameset.append(group)
    slices=_slices(epochs,samples)
    models=[f.native.total for f in frameset]
    spaces=[prod(models[a:b]) for a,b in slices]
    caps,_=allocation(spaces,extra)
    confirmed=defaultdict(list);frontiers={};prior=defaultdict(list);bodies={}
    for f in frameset:bodies.update(f.bodies)
    trials=reconstructed=0
    for e,proof,(a,b),candidates in zip(samples,proofs,slices,ranges(hint,spaces,caps)):
        refs={}
        for v in candidates:
            trials+=1
            digits=[0]*(b-a)
            for i in range(b-a-1,-1,-1):
                v,digits[i]=divmod(v,models[a+i])
            changed=defaultdict(list);points=defaultdict(list);valid=True
            for f,digit in zip(frameset[a:b],digits):
                group_rows=f.native.at(digit)
                if len({x for g in group_rows for x in g})!=len(f.points):
                    valid=False;break
                for k,g in zip(f.keys,group_rows):
                    members=tuple(f.points[i] for i in g)
                    if members not in refs:
                        refs[members]=f.pool.ref(members);reconstructed+=1
                    changed[k].append(refs[members]);points[k].extend(members)
            if not valid:continue
            updated={}
            try:
                if not keys:
                    require(proof is None,'surplus empty directory')
                elif kind=='grouped':
                    _group_check(source,views,tip,e,keys,proof,prior,changed)
                else:
                    require(kind=='ordinary','unknown native issuer')
                    for k,values in changed.items():
                        f=deepcopy(frontiers[k]) if k in frontiers else terminal.Frontier()
                        for ref in values:f.append_leaf(ref)
                        updated[k]=f
                    items=[(updated.get(k) or frontiers[k]).root if k in updated or k in frontiers else None for k in routes]
                    binary.restore(proof,routes,items,views[e].mapping)
            except ValueError:
                continue
            for k,rows in points.items():confirmed[k].extend(rows)
            if kind=='ordinary':frontiers.update(updated)
            else:
                for k,rows in changed.items():prior[k].extend(rows)
            break
        else:raise ValueError('no candidate passes the actual historical directory checks')
    out=[];used=set()
    for k,lo,hi,last in normal:
        ps=confirmed.get(k,());a,b=bisect_left(ps,lo),bisect_left(ps,hi)
        chosen=ps[max(a,b-1) if last else a:b]
        require(all(i in bodies for i in chosen),'unavailable original payload')
        used.update(chosen);out.append(tuple((i,bodies[i]) for i in chosen))
    require(used==bodies.keys(),'extraneous original body')
    return tuple(out),dict(actual_trials=trials,computed_group_refs=reconstructed,outputs=len(used),directory_checks=len(samples))
