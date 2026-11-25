"""Literal-name gaps and guarded posting windows rooted at a historical backward radix row."""

from bisect import bisect_left
from dataclasses import dataclass

import birth_predecessors as births
from backward_radix_rows import POST_EMPTY,Writer,body_hash,natural,prove,read,word
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import U64,indexed_window
from vindex_history import Opening,verify_positions


@dataclass(frozen=True,slots=True)
class State:
    name:bytes|None
    successor:bytes|None
    count:int
    post:bytes

    def wire(self):
        return [self.name,self.successor,self.count,self.post]

    def digest(self):
        return body_hash(*self.wire())


class LiteralProjection:
    """The source's canonical dense births, old gap endpoints and position-vector updates."""
    def __init__(self):
        self.ends=[0]
        self.ids={None:0}
        self.names=[None]
        self.following=[None]
        self.births=None
        self.positions=[[]]
        self.postings=[Directory(TreeHash,True)]

    def state(self,s):
        post=self.postings[s]
        return State(self.names[s],self.following[s],post.count,post.root())

    def update_literals(self,end,groups):
        require(natural(end) and end>=self.ends[-1],"reversed radix source calendar")
        require(isinstance(groups,dict) and all(type(k) is bytes for k in groups),"invalid normalized names")
        names=sorted(groups)
        for name in names:
            ps=groups[name]
            require(type(name) is bytes and ps and all(natural(p) and self.ends[-1]<=p<end for p in ps)
                    and all(a<b for a,b in zip(ps,ps[1:])),"invalid normalized posting batch")
        dirty=set()
        for name in names:
            if name not in self.ids:
                prior=births.at(self.births,name,len(self.names))
                p=self.ids[prior]
                s=len(self.names)
                self.births=births.insert(self.births,name,s)
                self.ids[name]=s
                self.names.append(name)
                self.following.append(self.following[p])
                self.following[p]=name
                self.positions.append([])
                self.postings.append(Directory(TreeHash,True))
                dirty.add(p)
            s=self.ids[name]
            self.positions[s].extend(groups[name])
            for p in groups[name]:
                self.postings[s].append_leaf(TreeHash.leaf(U64.pack(p)))
            dirty.add(s)
        return sorted(dirty)


class Archive(LiteralProjection):
    def __init__(self,profile=1,*,capture=False,writer=None):
        super().__init__()
        self.writer=Writer(profile) if writer is None else writer
        require(self.writer.profile==profile and self.writer.last is None,"radix writer already used or wrong profile")
        self.bank=[]
        self.bodies=[]
        self.tables=[] if capture else None
        self.cuts=[]
        self.emit(0)
        self.cuts.append(1)

    def emit(self,s):
        body=self.state(s)
        row,entries=self.writer.append(s,body.digest(),capture=self.tables is not None)
        self.bank.append(row)
        self.bodies.append(body)
        if self.tables is not None:self.tables.append(entries)

    def publish(self,end,groups):
        for s in self.update_literals(end,groups):self.emit(s)
        self.ends.append(end)
        self.cuts.append(len(self.bank))
        return self.writer.last

    def target(self,epoch,key):
        require(type(key) is bytes and natural(epoch) and epoch<len(self.cuts),"bad historical literal query")
        seq=self.cuts[epoch]
        pred=births.at(self.births,key,self.bank[seq-1].slots-1)
        return self.ids[pred]

    def key(self,epoch,key,lookup=None):
        target=self.target(epoch,key)
        seq=self.cuts[epoch]
        if lookup is None:
            require(self.tables is not None,"no private address locator")
            lookup=lambda row:self.tables[row.seq-1]
        hops=prove(self.bank,seq,target,self.writer.profile,lookup)
        last=hops[-1][0]
        require(self.bank[last-1].slot==target,"private search lost the issued predecessor")
        body=self.bodies[last-1]
        return [target,body.wire(),hops],body if body.name==key else None

    def window(self,epoch,key,lo,hi,latest,lookup=None):
        require(0<=lo<=hi<=self.ends[epoch] and type(latest) is bool,"invalid posting window")
        point,body=self.key(epoch,key,lookup)
        if body is None:
            return [point,None]
        s=point[0]
        ps=self.positions[s]
        n=body.count
        cut=self.postings[s].at(n)
        page=indexed_window(n,lo,hi,latest,lambda p:bisect_left(ps,p,0,n),ps.__getitem__,
                            lambda a,b:tuple(ps[a:b]),cut.subroot)
        return [point,[page.before,page.hits,page.after,page.hidden,page.ops]]


def read_key(seq,root,key,profile,point):
    require(type(key) is bytes and isinstance(point,(list,tuple)) and len(point)==3,"invalid literal request")
    target,data,hops=point
    require(isinstance(data,(list,tuple)) and len(data)==4,"invalid radix state fields")
    return check_literal(target,key,data,read(seq,root,target,profile,hops))


def check_literal(target,key,data,authenticated):
    require(natural(target) and type(key) is bytes and isinstance(data,(list,tuple)) and len(data)==4,
            "invalid authenticated literal fields")
    body=State(*data)
    require((target==0)==(body.name is None) and (body.name is None or type(body.name) is bytes) and
            (body.successor is None or type(body.successor) is bytes) and
            (body.name is None or body.successor is None or body.name<body.successor) and
            natural(body.count) and word(body.post) and
            (body.count>0 if target else body.count==0 and body.post==POST_EMPTY),"invalid original key state")
    require(authenticated==body.digest(),"unbound literal state")
    if body.name==key:return body
    require((body.name is None or body.name<key) and (body.successor is None or key<body.successor),
            "requested name outside the authenticated gap")
    return None


def read_window(seq,root,end,key,lo,hi,latest,profile,packet):
    require(isinstance(packet,(list,tuple)) and len(packet)==2,"unknown historical window")
    point,fields=packet
    body=read_key(seq,root,key,profile,point)
    return check_window(body,end,lo,hi,latest,fields)


def check_window(body,end,lo,hi,latest,fields):
    if fields is None:
        page=None
    else:
        require(isinstance(fields,(list,tuple)) and len(fields)==5,"invalid posting fields")
        a,hit,b,hidden,ops=fields
        require(isinstance(hit,(tuple,list)) and isinstance(hidden,(tuple,list)),"invalid posting sequence")
        page=Opening(a,tuple(hit),b,tuple(hidden),ops)
    return verify_positions(None if body is None else body.post,0,end,lo,hi,latest,page)
