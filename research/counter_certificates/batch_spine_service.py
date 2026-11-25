"""Generic source publications, issued literal gaps, guarded posting ranges and independent original records."""

from bisect import bisect_left,bisect_right

import birth_predecessors as births
from backward_radix_rows import POST_EMPTY,natural
from backward_radix_service import LiteralProjection,State,check_literal,check_window
from batch_spine_history import History,read
from packed_digit_runs import require
from vindex_external_audit import indexed_window
from vindex_history import verify_raw_records
from check_signed_native_hard import raw_sides


class Archive(LiteralProjection):
    def __init__(self,profile=1):
        super().__init__()
        self.current={0:self.state(0)}
        self.versions=[[(0,self.current[0])]]
        self.history=History(profile=profile,sentinel=self.current[0].digest())

    def publish(self,end,groups):
        dirty=self.update_literals(end,groups)
        epoch=len(self.ends)
        updates={}
        for s in dirty:
            value=self.state(s)
            updates[s]=value.digest()
            self.current[s]=value
            if s==len(self.versions):self.versions.append([])
            self.versions[s].append((epoch,value))
        self.history.publish(updates)
        self.ends.append(end)
        return self.history.heads[-1]

    def target(self,epoch,k):
        require(natural(epoch) and epoch<len(self.ends) and type(k) is bytes,"unknown old literal query")
        head=self.history.heads[epoch]
        return self.ids[births.at(self.births,k,head.slots-1)]

    def state_at(self,epoch,s):
        versions=self.versions[s]
        i=bisect_right(versions,epoch,key=lambda row:row[0])-1
        require(i>=0,"unknown historical dense slot")
        return versions[i][1]

    def key(self,epoch,k):
        s=self.target(epoch,k)
        value=self.state_at(epoch,s)
        return [s,value.wire(),self.history.open(epoch,s)],value if value.name==k else None

    def window(self,epoch,k,lo,hi,latest):
        require(natural(epoch) and epoch<len(self.ends) and 0<=lo<=hi<=self.ends[epoch]
                and type(latest) is bool,"invalid original posting window")
        point,body=self.key(epoch,k)
        if body is None:return [point,None]
        s=point[0]
        ps=self.positions[s]
        cut=self.postings[s].at(body.count)
        page=indexed_window(body.count,lo,hi,latest,lambda x:bisect_left(ps,x,0,body.count),ps.__getitem__,
                            lambda a,b:ps[a:b],cut.subroot)
        return [point,[page.before,page.hits,page.after,page.hidden,page.ops]]

    def records(self,epoch,k,lo,hi,latest,raw_view,rows):
        require(raw_view.n==self.ends[epoch],"different historical chronological source")
        window=self.window(epoch,k,lo,hi,latest)
        hits=read_window(self.history.heads[epoch],raw_view.n,k,lo,hi,latest,window)
        bodies=[rows[p] for p in hits]
        sides=raw_sides(raw_view,list(hits),dict(zip(hits,bodies))) if hits else b""
        return [window,bodies,sides]


def read_key(head,k,packet):
    require(isinstance(packet,(tuple,list)) and len(packet)==3,"malformed historical point")
    s,body,proof=packet
    return check_literal(s,k,body,read(head,s,proof))


def read_window(head,end,k,lo,hi,latest,packet):
    require(isinstance(packet,(tuple,list)) and len(packet)==2 and natural(end) and natural(lo) and natural(hi)
            and lo<=hi<=end and type(latest) is bool,"invalid historical window")
    point,fields=packet
    return check_window(read_key(head,k,point),end,lo,hi,latest,fields)


def read_records(head,end,raw_root,k,lo,hi,latest,packet):
    require(isinstance(packet,(tuple,list)) and len(packet)==3,"malformed historical result")
    window,bodies,sides=packet
    require(isinstance(bodies,(tuple,list)) and type(sides) is bytes and len(sides)%32==0,
            "bad returned original raw frontier")
    hits=read_window(head,end,k,lo,hi,latest,window)
    require(len(hits)==len(bodies) and (hits or not sides),"missing raw rows or redundant proof")
    if hits:verify_raw_records(end,raw_root,hits,tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    return list(zip(hits,bodies))
