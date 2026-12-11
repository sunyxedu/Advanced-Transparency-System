"""Read a registered-key gap or a single immutable occurrence boundary at an exact issued cutoff."""

from bisect import bisect_left
from dataclasses import replace

import age_hash_forest as forest
import birth_registry as registry
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from one_boundary_window import extend
from packed_digit_runs import require
from registered_rows import Entry, VerifiedGroupSource, at, combined
from rfc_catalog_query import consistency_path, verify_consistency
from vindex_history import digest, uint


ABSENT, SUCCESSOR, TERMINAL_RANGE, TERMINAL_LAST = range(4)


def query(a,index,size,name,lo,hi,latest,*,nearest=False,payload=None):
    p,cut=a.p,a.states[index].cut
    require(uint(lo) and uint(hi) and lo<=hi<=size<=cut.size and type(latest) is bool,'unknown issued query extent')
    key=route(name)
    bridge=consistency_path(a.tree.at(cut.size),size)
    def packet(anchor, j, fields):
        if anchor==8:
            fields.append(a.issued(j))
        return caps.encode(fields)
    def choices(birth):
        out=list(a.anchors(index,birth))
        return out[-1:] if nearest else out
    if key not in a.first or a.first[key]>=hi:
        return min((packet(choice,j,[bridge,choice+ABSENT,registry.compact(key,reg.open(key))])
                    for choice,j,reg in choices(True)),key=len)
    positions,ordinals=a.positions[key],a.ordinals[key]
    visible=len(positions) if index==a.states[-1].index else bisect_left(positions,cut.size)
    right=visible if hi==cut.size else bisect_left(positions,hi,0,visible)
    i,row,mode,metadata,hint,values=boundary(a,key,lo,hi,latest,visible,right,payload)
    variants=[]
    for choice,j,store in choices(False):
        value,path=store.open(i)
        following=row.following if row.following<=a.states[j].cut.events else 0
        require(replace(row,following=following).tag(p)==value,'different stored occurrence')
        variants.append(packet(choice,j,[bridge,choice+mode,i,row.rank,following,metadata,hint,values,path]))
    return min(variants,key=len)



def boundary(a,key,lo,hi,latest,visible,right,payload):
    positions,ordinals=a.positions[key],a.ordinals[key]
    left=(right-1 if right and positions[right-1]>=lo else right) if latest else bisect_left(positions,lo,0,right)
    values=[[pos,a.raw[pos] if payload is None else payload(key,pos)] for pos in positions[left:right]]
    i=ordinals[right] if right<visible else ordinals[right-1]
    row=a.rows[i]
    if right<visible:
        mode,metadata=SUCCESSOR,[row.pos,row.leaf]
    elif latest or not values:
        mode=TERMINAL_LAST
        metadata=None if values else [row.pos,row.leaf]
    else:
        mode,metadata=TERMINAL_RANGE,None
    if mode==TERMINAL_LAST:
        hint=row.prior if row.rank>1 else None
    elif not left:
        hint=None
    elif latest and values:
        hint=a.rows[ordinals[left]].prior
    else:
        prev=a.rows[ordinals[left-1]]
        hint=[prev.pos,prev.leaf,prev.prior if left>1 else None]
    return i,row,mode,metadata,hint,values


def historical(source,latest_roots,view,i,body,path):
    p,current,_,_=source
    require(combined(p,*latest_roots)==current.root and uint(i) and i<p.stride,'unapproved native occurrence root')
    if i>=view.cut.events:
        require(body is None and path is None,'unused old occurrence opening')
        return None
    item=Entry.parse(body)
    require(item.pos<view.cut.size and (not item.following or i+1<item.following<=current.cut.events),
            'incorrect original occurrence extent')
    forest.Suite(p.scope).open(latest_roots[0],current.cut.events,i,item.tag(p),path)
    return replace(item,following=0) if item.following>view.cut.events else item


def read(source,latest_roots,view,request,packet):
    require(not isinstance(source,VerifiedGroupSource),'use the grouped raw-record verifier for a group source')
    return read_units(source,latest_roots,view,request,packet)


def read_units(source,latest_roots,view,request,packet):
    p,current,_,_=source
    idx,size,raw,name,lo,hi,latest,root=request
    require(combined(p,*latest_roots)==current.root and idx==view.index and root==view.root and uint(size)
            and uint(lo) and uint(hi) and lo<=hi<=size<=view.cut.size and type(latest) is bool,
            'different original occurrence query')
    v=caps.decode(packet)
    require(type(v) is list and len(v)>=2 and type(v[1]) is int,'malformed original occurrence answer')
    verify_consistency(size,view.cut.size,raw,view.cut.raw,tuple(v[0]))
    key=route(name)
    selection,mode=divmod(v[1],4)
    if selection==1:
        require(combined(p,view.row_root,view.birth_root)==view.root,'different original native component roots')
        rows,births,limit=view.row_root,view.birth_root,view.cut.events
    elif selection==2:
        require(len(v)>=4 and type(v[-1]) is list and len(v[-1])==5,'missing authenticated covering issuance')
        cover=at(source,*v[-1])
        require(cover.index>=view.index,'lookup anchor precedes the requested original issuance')
        rows,births,limit=cover.row_root,cover.birth_root,cover.cut.events
        v=v[:-1]
    else:
        require(selection==0,'unknown lookup anchor')
        rows,births=latest_roots
        limit=current.cut.rows
    if mode==ABSENT:
        require(len(v)==3,'invalid birth proof')
        born=registry.first(p.scope,births,key,v[2])
        require(born is None or born>=hi,'key was already present in the requested raw range')
        return ()
    row, answer = recover_boundary(p,view,key,lo,hi,latest,v,mode,limit)
    forest.Suite(p.scope).open(rows,limit,v[2],row.tag(p),v[8])
    return answer


def recover_boundary(p,view,key,lo,hi,latest,v,mode,limit,*,fenced=False):
    require(len(v)==9 and mode in (SUCCESSOR,TERMINAL_RANGE,TERMINAL_LAST),'unknown occurrence boundary')
    _,_,i,rank,following,meta,hint,values,path=v
    require(uint(i) and i<view.cut.rows and uint(rank) and 0<rank<=i+1 and uint(following)
            and (not following or i+1<following<=limit) and type(values) is list
            and (not latest or len(values)<=1),'incorrect occurrence/rank bounds')
    if mode==SUCCESSOR:
        require(type(meta) is list and len(meta)==2 and uint(meta[0]) and hi<=meta[0]<view.cut.size
                and digest(meta[1]) and len(values)<rank,'incorrect upper occurrence')
        pos,leaf=meta
        _,prior,answer=extend(p,key,rank-1-len(values),hint,values,lo,hi,latest)
    else:
        require(fenced or not following or following>view.cut.events,'original terminal has a successor')
        if mode==TERMINAL_RANGE:
            require(not latest and meta is None and 0<len(values)<=rank,'incomplete terminal range')
            start,prior,answer=extend(p,key,rank-len(values),hint,values[:-1],lo,hi,False)
            item=values[-1]
            require(type(item) is list and len(item)==2 and uint(item[0]) and lo<=item[0]<hi and item[0]>start
                    and type(item[1]) is bytes,'incorrect final raw occurrence')
            pos,leaf=item[0],TreeHash.leaf(item[1])
            answer.append((pos,item[1]))
        else:
            require(hint is None if rank==1 else digest(hint),'incorrect terminal chain link')
            prior=p.start(key) if rank==1 else hint
            if values:
                require(latest and len(values)==1 and meta is None and type(values[0]) is list and len(values[0])==2
                        and uint(values[0][0]) and lo<=values[0][0]<hi and type(values[0][1]) is bytes,
                        'incorrect latest raw record')
                pos,data=values[0]
                leaf,answer=TreeHash.leaf(data),[(pos,data)]
            else:
                require(type(meta) is list and len(meta)==2 and uint(meta[0]) and meta[0]<lo and digest(meta[1]),
                        'missing original terminal result')
                pos,leaf=meta
                answer=[]
    row=Entry(key,rank,pos,leaf,prior,following)
    return row,tuple(answer)
