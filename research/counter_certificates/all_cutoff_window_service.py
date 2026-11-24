"""Optimize and read complete original BI windows over all genesis cutoffs and switches between two genuine views."""

from bisect import bisect_left
from itertools import accumulate
from struct import pack

import external_prefix_caps as wire
from dynamic_interval_assignment import sweep
from monotone_graph import Reader
from ordered_batch_reader import elementary,output
from ordered_view_evidence import Names,OrderedView,read_view
from packed_digit_runs import require
from progressive_bi_source import distinct,frame,replay_answers
from reader_raw_cover import read_cover
from term_interval_portfolio import optimum,Period
import shared_issuance_cover as issuances
import shared_window_inputs as raw_pins
from shared_window_service import checked_requests


def divide(segments,h,sides,changes):
    """Apply absolute switch positions on the surviving original demand without expanding its coordinate list."""
    local=[]
    assigned=[[] for _ in range(sides)]
    spans=[[] for _ in range(sides)]
    base=0
    idx=0
    any_active=False
    for name,lo,hi in segments:
        if lo<h:
            local.append((name,lo,min(hi,h)))
        start=max(lo,h)
        pos=base+start-lo
        end=base+hi-lo
        while pos<end:
            require(sides>0,'required suffix has no genuine native witness')
            if idx<len(changes) and changes[idx]==pos:
                require(any_active,'switch before the first native position')
                idx+=1
            until=min(end,changes[idx]) if idx<len(changes) else end
            require(until>pos,'switch inside an omitted replay prefix')
            side=idx%2 if sides==2 else 0
            block=assigned[side]
            if block and block[-1][0]==name and block[-1][2]==start:
                block[-1]=name,block[-1][1],start+until-pos
            else:
                block.append((name,start,start+until-pos))
            if spans[side] and spans[side][-1][1]==pos:
                spans[side][-1]=(spans[side][-1][0],until)
            else:
                spans[side].append((pos,until))
            any_active=True
            start+=until-pos
            pos=until
        base=end
    require(idx==len(changes) and all(assigned),'unused native view or switch')
    return local,assigned,spans


class AllCutoffs:
    def __init__(self,batch,pair):
        self.batch=batch
        self.pair=tuple(pair)
        require(len(pair)==2 and 0<pair[0]<pair[1]<=batch.last.index,'invalid pair of original views')
        self.sizes=[batch.data.views['ordinary'][e].size for e in pair]
        self.segments=elementary(batch.qs,batch.latest,self.sizes)
        self.views=[OrderedView(batch.data.ordinary,e,self.segments,batch.pool,batch.names,
                                coordinates=True,free_by_key=batch.free_by_key) for e in pair]
        offsets=[0,*accumulate(b-a for _,a,b in self.segments)]
        edges=set(offsets)
        for tree in self.views:
            for v in tree.periods.values():
                edges.update((v.first,v.last+1))
        self.points=sorted(edges)
        rank={p:i for i,p in enumerate(self.points)}
        self.periods=[{(c,k):Period(rank[v.first],rank[v.last+1]-1,v.weight) for k,v in tree.periods.items()}
                      for c,tree in enumerate(self.views)]
        self.width=max(1,(offsets[-1].bit_length()+7)//8)
        self.expires=[]
        self.lo=[]
        self.fees=[]
        for j,(_,start,_) in enumerate(self.segments):
            for k in range(rank[offsets[j]],rank[offsets[j+1]]):
                end=start+self.points[k+1]-offsets[j]
                self.lo.append(start+self.points[k]-offsets[j])
                self.expires.append(end)
                self.fees.append(tuple(0 if end<=n else None for n in self.sizes))
        self.preludes=[]
        self.licences=[]
        all_preludes=[batch.prelude([e for j,e in enumerate(pair) if mask>>j&1]) for mask in range(4)]
        for used in range(4):
            prelude=min((v for mask,v in enumerate(all_preludes) if mask&used==used),key=len)
            self.preludes.append(prelude)
            self.licences.append(len(prelude)+1+used.bit_count()*batch.view_width+
                                 (1+self.width if used==3 else 0))
        self.fixed=24+len(batch.hints)
        low=max((h for h,f in zip(self.expires,self.fees) if f==(None,None)),default=0)
        self.candidates=sorted(t for t in {0,*self.expires} if t>=low)
        self.rawfees={h:self.fixed+batch.raw.cost(h) for h in self.candidates}

    def dynamic(self):
        result=sweep(self.expires,*self.periods,[(h,self.rawfees[h]) for h in self.candidates],
                     fees=self.fees,licence=self.licences,switch_tiers=[(0,self.width)])
        return result.cost,result.cutoff,result.choices,dict(result.curve)

    def static(self,h):
        active=[i for i,t in enumerate(self.expires) if t>h]
        count=len(active)
        if not count:
            return self.licences[0],[None]*len(self.expires)
        sides=[]
        for orig in self.periods:
            new={}
            for key,v in orig.items():
                a=bisect_left(active,v.first)
                b=bisect_left(active,v.last+1,a)
                if a<b:
                    new[key]=Period(a,b-1,v.weight)
            sides.append(new)
        limit=1+sum(p.weight for terms in sides for p in terms.values())+count*self.width
        best=None
        for allowed in (1,2,3):
            tariffs=[tuple(0 if allowed>>c&1 and self.fees[i][c] is not None else limit for c in (0,1)) for i in active]
            if any(line==(limit,limit) for line in tariffs):
                continue
            fit=optimum(count,*sides,fees=tariffs,switch=self.width)
            used=sum(1<<side for side in set(fit.choices))
            value=fit.cost+self.licences[used]
            if best is None or value<best[0]:
                best=value,fit.choices
        require(best is not None,'no eligible original source')
        path=[None]*len(self.expires)
        for i,side in zip(active,best[1],strict=True):
            path[i]=side
        return best[0],path

    def bounded(self):
        """Use valid monotone lower bounds; return evaluated points separately from the chosen optimum."""
        import heapq
        grid=self.candidates
        memo={}
        best=None
        def evaluate(i):
            nonlocal best
            if i not in memo:
                fee,path=self.static(grid[i])
                memo[i]=fee
                candidate=fee+self.rawfees[grid[i]],grid[i]
                if best is None or candidate<best[:2]:
                    best=(*candidate,path)
            return memo[i]
        queue=[]
        def insert(l,r):
            a,b=evaluate(l),evaluate(r)
            if r-l>1 and a!=b:
                bound=self.rawfees[grid[l]]+b
                if (bound,grid[l])<best[:2]:
                    heapq.heappush(queue,(bound,l,r))
        insert(0,len(grid)-1)
        while queue:
            bound,l,r=heapq.heappop(queue)
            if (bound,grid[l])<best[:2]:
                middle=(l+r)//2
                insert(l,middle)
                insert(middle,r)
        return (*best,{grid[i]:v+self.rawfees[grid[i]] for i,v in memo.items()})

    def message(self,cost,h,path,*,ranked=False):
        used=sorted({v for v in path if v is not None})
        mask=sum(1<<v for v in used)
        changes=[]
        first=last=None
        for i,v in enumerate(path):
            require((v is None)==(self.expires[i]<=h),'incorrect active original position')
            if v is None:
                continue
            require(self.fees[i][v] is not None,'chosen original source ends too early')
            if first is None:
                first=v
            elif v!=last:
                changes.append(self.points[i]+max(0,h-self.lo[i]))
            last=v
        batch=self.batch
        packet=bytearray((b'PBsweep2' if ranked else b'PBsweep1')+pack('>Q',h)+batch.hints+frame(self.preludes[mask])+frame(batch.raw.encode(h)))
        packet.append(len(used))
        for c in used:
            packet.extend(self.pair[c].to_bytes(batch.view_width,'big'))
        if len(used)==2:
            packet.append(first)
            for p in [*changes,0]:
                packet.extend(p.to_bytes(self.width,'big'))
        order=[] if not used else [first] if len(used)==1 else [first,first^1]
        _,assigned,ranges=divide(self.segments,h,len(used),changes)
        for c in used:
            arm=order.index(c)
            if ranked:
                from progressive_issuer_views import fields
                directory,program,_=fields(batch.data,self.pair[c],[(*q,False) for q in assigned[arm]])
                packet.extend(frame(directory)+frame(program))
            else:
                packet.extend(frame(self.views[c].encode_ranges(ranges[arm])))
        if not ranked:
            require(len(packet)==cost,'optimized combined price differs from original serialized proof')
        return bytes(packet)


def read(source,trust,mapper,questions,packet):
    rules,last,_,_=source
    require(trust.parts[2]==2 and rules.scope==trust.rules().scope,'different native source authority')
    r=Reader(packet)
    tag=r.take(8)
    require(tag in (b'PBsweep1',b'PBsweep2'),'unknown ordered first-read program')
    h=r.number(8)
    qs=distinct(questions)
    pw=max(1,(last.state.size.bit_length()+7)//8)
    latest={}
    for q in qs:
        if q[3]:
            hint=r.number(pw)
            latest[q]=hint-1 if hint else None
    extra,issued,bridges=wire.decode(r.take(r.number(4)))
    require(type(extra) is list and extra==sorted(set(extra)) and all(type(e) is int and 0<e<=last.index for e in extra),
            'bad optional native source list')
    ids=sorted(set(extra).union(q[0] for q in questions))
    views=issuances.verify(source,ids,issued)
    pins=checked_requests('ordinary',questions,source,views)
    certified={v.size:v.raw for v in views.values()}
    certified[last.state.size]=last.state.raw
    raw_pins.verify(pins,certified,{},bridges)
    rows=read_cover(last.state.size,h,last.state.raw,r.take(r.number(4)))
    segments=elementary(qs,latest,())
    extent=sum(b-a for _,a,b in segments)
    vw=max(1,(last.index.bit_length()+7)//8)
    sides=r.number(1)
    require(sides<=2,'too many selected original views')
    es=[r.number(vw) for _ in range(sides)]
    require(es==sorted(set(es)) and all(e in views for e in es),'unlicensed native scope')
    first=0
    changes=[]
    if sides==2:
        first=r.number(1)
        require(first<2,'invalid first view')
        w=max(1,(extent.bit_length()+7)//8)
        while True:
            p=r.number(w)
            if not p:
                break
            require(p<extent and (not changes or changes[-1]<p),'invalid absolute source-switch rank')
            changes.append(p)
    local,assigned,_=divide(segments,h,sides,changes)
    result=replay_answers(trust,mapper,rows,h,[(*q,False) for q in local])
    parts={q[:3]:v for q,v in result.items()}
    names=Names(q[0] for q in qs)
    hashes={}
    for side,e in enumerate(es):
        segment=assigned[side^first] if sides==2 else assigned[side]
        if tag==b'PBsweep2':
            import rank_batch_service as native
            from progressive_issuer_views import at_view
            requests=at_view(views[e],e,[(*q,False) for q in segment])
            anchors,keys=native.requests_at(requests,{e:views[e]},views[e])
            found,_=native.read_program(views[e],requests,anchors,keys,r.take(r.number(4)),
                                        r.take(r.number(4)),supplied_rows=rows)
        else:
            found=read_view(views[e],names,rows,r.take(r.number(4)),segment,hashes=hashes)
        parts.update(zip(segment,found,strict=True))
    r.done()
    order=sorted(parts)
    return output(questions,latest,order,[parts[q] for q in order])
