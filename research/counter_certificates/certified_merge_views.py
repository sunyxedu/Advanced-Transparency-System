"""Verify merged ranks directly inside a genuinely source-certified BH old snapshot."""

from authenticated_merge_ranks import resolve_views, uint
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from snapshot_hash_archive import _root_and_answers


def geometry(head, requested, spans, partitions):
    require(len(requested)==len(spans)==len(partitions),'missing authenticated view')
    ranges=set()
    for (u,v),(a,b) in zip(spans,partitions,strict=True):
        require(all(uint(i) for i in (u,v,a,b)) and u<=v<=head.count and a<=b<=v-u,
                'invalid source subrange or corank')
        ranges.update(i for i in (u-1,u,v-1,v) if 0<=i<head.count)
        ranges.update(range(u+max(0,a-1),u+min(v-u,b+1)))
    return sorted(ranges)


def produce(snapshot, names, request, records):
    ids=tuple(route(k) for k in names)
    spans=[(snapshot.rank((k,0)),snapshot.rank((k,snapshot.head.size))) for k in ids]
    kind,lo,hi=request
    counts=[v-u for u,v in spans]
    def lower(raw_position):
        return [snapshot.rank((k,raw_position))-u for k,(u,_) in zip(ids,spans,strict=True)]
    def corank(t):
        if t==sum(counts):
            return counts
        if t==0:
            return [0]*len(ids)
        low,high=0,snapshot.head.size-1
        while low<high:
            pivot=(low+high)//2
            if sum(lower(pivot+1))>t:
                high=pivot
            else:
                low=pivot+1
        cut,after=lower(low),lower(low+1)
        extra=t-sum(cut)
        for s,k in enumerate(after):
            add=min(extra,k-cut[s])
            cut[s]+=add
            extra-=add
        require(extra==0,'incomplete tie groups at actual raw position')
        return cut
    if kind=='rank':
        require(0<=lo<hi<=sum(counts),'bad query selection')
        parts=list(zip(corank(lo),corank(hi),strict=True))
    else:
        target=hi if kind=='latest' else lo
        parts=list(zip(lower(target),lower(hi),strict=True))
    if kind=='latest':
        prior=[(snapshot.select(u+a-1)[1],s,a-1) for s,((u,_),(a,_)) in enumerate(zip(spans,parts,strict=True)) if a]
        expected=sorted(x for x in prior if x[0]>=lo)[-1:]
    else:
        expected=sorted((snapshot.select(u+i)[1],s,i) for s,((u,_),(a,b)) in enumerate(zip(spans,parts,strict=True))
                        for i in range(a,b))
    ranks=geometry(snapshot.head,names,spans,parts)
    program=snapshot._cut(ranks)
    return [spans,parts,program,[records[p] for p in sorted({p for p,_,_ in expected})]],expected


def receive(head, names, request, wire):
    spans,parts,program,raw = wire
    ids=tuple(route(k) for k in names)
    require(names and len(set(names))==len(names) and len(set(ids))==len(ids),'repeated source route')
    require(type(request) in (tuple,list) and len(request)==3,'bad historical request')
    kind,lo,hi=request
    require(kind in ('rank','key','latest') and uint(lo) and uint(hi) and lo<hi,'invalid rank/time window')
    if kind!='rank':
        require(hi<=head.size,'query beyond the original raw cutoff')
    require(len(parts)==len(ids) and all(len(p)==2 and all(uint(n) for n in p) for p in parts),
            'malformed native co-rank request')
    if kind=='rank':
        require(sum(p[0] for p in parts)==lo and sum(p[1] for p in parts)==hi,
                'uncapped or wrong native rank interval')
    elif kind=='latest':
        require(all(a==b for a,b in parts),'uncapped latest guard request')
    else:
        require(all(b-a<=hi-lo for a,b in parts),'too many postings for an original raw window')
    needed=geometry(head,names,spans,parts)
    # Each original B+ page contributes at most two binary levels. Non-root
    # internal pages have at least two children; the root can add one page.
    require(len(program)<=1+4*len(needed)*(head.count.bit_length()+1),'oversized native rank frontier')
    if needed:
        # The existing reader validates every count bound and every true
        # BHentry1/ASbranch preimage, with no extra stored authentication keys.
        actual,_=_root_and_answers(head,(),[b'BHquery1',program,[]])
        require(actual==head.digest,'old signed shape does not match candidate snapshot')
    else:
        require(head.count==0 and head.digest==TreeHash.empty and not program,'missing genuine snapshot proof')
    opened={}
    pos=0
    for item in program:
        if item==2:
            continue
        if item[0]==0:
            pos+=item[1]
        else:
            _,key,p,h=item
            opened[pos]=(int.from_bytes(key,'big'),p,h)
            pos+=1
    require(sorted(opened)==needed and pos==head.count,'different actual absolute ranks')
    for k,(u,v) in zip(ids,spans,strict=True):
        require((u==0 or opened[u-1][0]<k) and (v==head.count or opened[v][0]>k),
                'run omitted true boundary occurrences')
        if u<v:
            require(opened[u][0]==opened[v-1][0]==k,'claimed run has another route')
        # For u=v the strict exterior tests certify genuine absence.
    def source(s,first,stop,empty):
        require(empty is None,'unexpected independent source commitment')
        offset=spans[s][0]
        values=[opened[offset+i] for i in range(first,stop)]
        require(all(k==ids[s] for k,_,_ in values),'guard outside its certified original route')
        return [p.to_bytes(8,'big')+h for _,p,h in values]
    query=(kind,lo,hi) if kind=='rank' else (kind,lo.to_bytes(8,'big'),hi.to_bytes(8,'big'))
    answers=resolve_views([v-u for u,v in spans],query,[[[a,b,None] for a,b in parts],None],source,key=lambda row:row[:8])
    by_pos={}
    for _,_,row in answers:
        p=int.from_bytes(row[:8],'big')
        require(len(row)==40 and by_pos.setdefault(p,row[8:])==row[8:],'conflicting original returned digests')
    positions=sorted(by_pos)
    require(len(raw)==len(positions) and all(type(r) is bytes and TreeHash.leaf(r)==by_pos[p]
            for p,r in zip(positions,raw,strict=True)),'wrong original raw return body')
    return [(int.from_bytes(row[:8],'big'),s,i) for s,i,row in answers]
