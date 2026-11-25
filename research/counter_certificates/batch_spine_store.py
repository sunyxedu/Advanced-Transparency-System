"""Independent seekable source archive for simultaneous-update branch and unary-path tokens."""

from bisect import bisect_left
from contextlib import ExitStack
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from backward_radix_service import State
from backward_radix_store import Common, _Numbers, _install, _push, _rank, _rightmost_min_slots, page_hits, write_source_files
from batch_spine_clocks import Clocks, FrozenClocks
from batch_spine_hashes import BRANCH, LEAF, NIL, SPINE_EXIT, Head, fork, leaf, spine, word
from batch_spine_history import History, Token
from batch_spine_service import read_window
from ct_cold_disclosure import TreeHash, visit
from external_prefix_caps import encode
from laminar_rank_log import frontier, hashes
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_dated_storage import Source, _Sections, _packed, _write
from vindex_history import verify_raw_records


MAGIC=b"SpDisk01"


@dataclass(frozen=True)
class Release:
    epoch:int
    end:int
    slots:int
    profile:int
    raw:bytes
    chain:bytes
    token:bytes

    def head(self):
        return Head(self.epoch,self.slots,self.profile,self.token)

    def fields(self):
        return [self.epoch,self.end,self.slots,self.profile,self.raw,self.chain,self.token]

    def digest(self):
        return sha256(b"SpCut001"+pack(">QQQQ",self.epoch,self.end,self.slots,self.profile)+
                      self.raw+self.chain+self.token).digest()


def issue_join(left,right):
    return sha256(b"SpIss001"+left+right).digest()


def typed_sections(history):
    heads=history.heads;epochs=len(heads)
    # Consecutive tokens at each epoch are indexed by their actual (top, prefix)
    # owner. Digests are regenerated locally; no bidirectional hash directory is needed.
    ordered=sorted(history.owners.items())
    number={d:i for i,(_,d) in enumerate(ordered)}
    starts=[0]*(epochs+1)
    kinds=[];tops=[];bottoms=[];coords=[];aggregates=bytearray()
    internal=[]
    for (e,top,prefix),digest in ordered:
        token=history.tokens[digest]
        require(token.epoch==e and token.top==top and
                (token.coordinate if token.kind==BRANCH else token.coordinate>>top)==prefix,
                "invalid published token coordinate")
        starts[e+1]+=1
        kinds.append(token.kind);tops.append(top);bottoms.append(token.bottom);coords.append(token.coordinate)
        internal.append(token.kind!=LEAF)
        if token.kind!=LEAF:aggregates.extend(token.value)
        if token.kind==SPINE_EXIT:
            child=history.tokens[token.child]
            require(child.kind in (LEAF,BRANCH) and child.epoch==e and child.top==token.bottom and
                    history.owners[e,token.bottom,token.coordinate>>token.bottom]==token.child,
                    "unlicensed compressed child anchor")
    for e in range(epochs):starts[e+1]+=starts[e]
    from vindex_dated_storage import _rank as rank_flags
    fields=dict(heads=_packed(number[h.token] for h in heads),token_starts=_packed(starts),
                kinds=_packed(kinds),tops=_packed(tops),bottoms=_packed(bottoms),coords=_packed(coords),
                internal=rank_flags(internal),values=(bytes(aggregates),[]),
                masks=_packed(m for _,_,m in history.events))
    return fields,[kinds.count(LEAF),kinds.count(BRANCH),kinds.count(SPINE_EXIT)]


def _export(folder,publisher,records,releases,authority,grain,raw_grain,names_block,geometry,clock_format,repair_budget):
    history=publisher.history
    heads=history.heads;epochs=len(heads);profile=history.profile
    require(len(releases)==len(publisher.ends)==epochs and
            all(c.head()==h and c.end==end for c,h,end in zip(releases,heads,publisher.ends,strict=True)),
            "different actual native source publications")
    names=sorted(publisher.names[1:])
    permutation=[publisher.ids[k] for k in names]
    inverse=[0]*len(publisher.names)
    offsets=[0]
    with (folder/"names").open("wb") as f:
        for i,(name,s) in enumerate(zip(names,permutation,strict=True)):
            inverse[s]=i;f.write(name);offsets.append(f.tell())
    blocks=[min(permutation[i:i+names_block]) for i in range(0,len(names),names_block)]
    width,minima=_rightmost_min_slots(blocks,len(inverse))
    lists=(publisher.positions[s] for s in (0,*permutation))
    shared=write_source_files(folder,records,lists,authority,grain=grain,raw_grain=raw_grain)
    clock=Clocks(profile=profile)
    last=0
    for stop in history.ends:
        clock.append([s for _,s,_ in history.events[last:stop]])
        last=stop
    nav=clock.write(folder,format=clock_format)

    repair={}
    keep=None
    if repair_budget is not None:
        require(geometry,"bounded aggregate restoration requires a geometric store")
        from batch_spine_repair import choose
        keep,repair=choose(history,repair_budget)
    if geometry:
        from batch_spine_owner_geometry import sections as owner_sections
        sections,kinds=owner_sections(history,keep=keep)
        if geometry=="implicit":del sections["owned_levels"]
    else:
        sections,kinds=typed_sections(history)
    sections.update(ends=_packed(publisher.ends),slots=_packed(h.slots for h in heads),
                    event_starts=_packed([0,*history.ends]),event_slots=_packed(s for _,s,_ in history.events),
                    lex_slots=_packed(permutation),inverse=_packed(inverse),name_offsets=_packed(offsets),
                    minima=_packed(minima),chains=(b"".join(c.chain for c in releases),[]))
    with (folder/"history").open("wb") as f:
        peaks=[]
        for i,c in enumerate(releases):_push(f,peaks,i,c.digest(),1,issue_join)
    config=[profile,epochs,len(names),sum(kinds),width,names_block]
    if geometry:config.append(32)
    meta=_write(folder/"directory",MAGIC,config,sections)
    return dict(physical={p.name:p.stat().st_size for p in folder.iterdir()},common=shared,sections=meta,clock=nav,repair=repair,
                tokens=sum(kinds),leaves=kinds[0],branches=kinds[1],spines=kinds[2])


def write(folder,publisher,records,releases,authority,*,grain=8,raw_grain=8,names_block=16,geometry=False,clock_format="auto",repair_budget=None):
    folder=Path(folder);folder.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as temp:
        out=Path(temp)/"complete";out.mkdir()
        result=_export(out,publisher,records,releases,authority,grain,raw_grain,names_block,geometry,clock_format,repair_budget)
        _install(out,folder)
        return result


class Heads:
    def __init__(self,store):self.store=store
    def __len__(self):return self.store.epochs
    def __getitem__(self,e):
        a=self.store
        if not 0<=e<a.epochs:raise IndexError("unknown spine checkpoint")
        if a.geometry:
            return Head(e,a.slots[e],a.profile,a.geometry.head(e))
        i=a.meta.number("heads",e)
        # The token of a no-change publication may have been issued before e.
        born=bisect_left(a.token_starts,i+1)-1
        return Head(e,a.slots[e],a.profile,a.remember(i,born))


class Tokens:
    def __init__(self,store):self.store=store
    def __getitem__(self,h):
        a=self.store
        i,e=a.active[h]
        token=a.token(i,e)
        if token.kind==SPINE_EXIT:
            child=a.owner(e,token.bottom,token.coordinate>>token.bottom)
            require(a.remember(child,e)==token.child,"different original spine continuation")
        return token


class Archive:
    open=History.open
    material=History.material
    cells=History.cells

    def __init__(self,folder,*,mapped=False,indexed=False,meter=True):
        folder=Path(folder)
        self.stack=ExitStack()
        def take(x):
            self.stack.callback(x.close);return x
        try:
            self.common=take(Common(folder,mapped=mapped,meter=meter))
            self.meta=take(_Sections(folder/"directory",(MAGIC,),mapped=mapped,meter=meter))
            self.names=take(Source(folder/"names",mapped=mapped,meter=meter))
            self.history=take(Source(folder/"history",mapped=mapped,meter=meter))
            self.clock=take(FrozenClocks.open(folder,indexed=indexed,access="mmap" if mapped else "pread"))
            (self.profile,self.epochs,self.dictionary,self.token_count,self.width,self.block,*extra)=self.meta.config
            require(not extra or len(extra)==1 and extra[0]>0,"invalid owner geometry codec")
            require(self.clock.releases==self.epochs and self.clock.slots==self.dictionary+1 and
                    self.common.names==self.dictionary,"different source, issue or clock catalogues")
            labels=["ends","slots","event_starts","event_slots"]
            if not extra:labels.append("token_starts")
            for label in labels:
                setattr(self,label,_Numbers(self.meta,label))
            from batch_spine_owner_geometry import Geometry
            self.geometry=take(Geometry(self,extra[0])) if extra else None
            self.active={}
            self.heads,self.tokens=Heads(self),Tokens(self)
            self.caches=[]
            for field in ("lex","name","state","find_owner","record","label","cell"):
                bound=lru_cache(maxsize=256)(getattr(self,"_"+field))
                setattr(self,field,bound);self.caches.append(bound)
            self.owner=self.find_owner
            self.peak_active=0
        except BaseException:
            self.stack.close();raise

    def close(self):
        for f in self.caches:f.cache_clear()
        self.active.clear();self.stack.close()

    def __enter__(self):return self
    def __exit__(self,*_):self.close()

    def _lex(self,i):
        off=self.meta.number("name_offsets",i)
        return self.names.take(off,self.meta.number("name_offsets",i+1)-off)

    def _name(self,s):
        return self.lex(self.meta.number("inverse",s)) if s else None

    def neighbor(self,lo,hi,last,cap):
        stack=[(1,0,self.width)]
        while stack:
            node,first,n=stack.pop()
            a,b=first*self.block,(first+n)*self.block
            if a>=hi or lo>=b or self.meta.number("minima",node-1)>=cap:continue
            if n==1:
                a,b=max(a,lo),min(b,hi)
                for i in (range(b-1,a-1,-1) if last else range(a,b)):
                    s=self.meta.number("lex_slots",i)
                    if s<cap:return s
            else:
                m=n//2;l,r=(2*node,first,m),(2*node+1,first+m,m)
                stack.extend((l,r) if last else (r,l))
        return 0

    def target(self,e,key):
        a,b=0,self.dictionary
        while a<b:
            m=(a+b)//2
            if self.lex(m)<=key:a=m+1
            else:b=m
        return self.neighbor(0,a,True,self.slots[e])

    def _state(self,e,s):
        rank=1+self.meta.number("inverse",s) if s else 0
        left=self.common.meta.number("position_starts",rank)
        right=self.common.meta.number("position_starts",rank+1)
        count=bisect_left(self.common.positions,self.ends[e],left,right)-left
        value=self.common.post_root(rank,0,count) if count else TreeHash.empty
        following=self.neighbor(rank,self.dictionary,False,self.slots[e])
        return State(self.name(s),self.name(following),count,value)

    def _record(self,i):
        return tuple(self.meta.number(k,i) for k in ("kinds","tops","bottoms","coords"))

    def _find_owner(self,e,top,prefix):
        if self.geometry:return top,prefix
        a,b=self.token_starts[e],self.token_starts[e+1]
        stop=b
        while a<b:
            m=(a+b)//2;kind,t,_,coord=self.record(m)
            if (t,(coord if kind==BRANCH else coord>>t))<(top,prefix):a=m+1
            else:b=m
        require(a<stop,"missing physical token owner")
        kind,t,_,coord=self.record(a)
        require((t,coord if kind==BRANCH else coord>>t)==(top,prefix),"different physical token owner")
        return a

    def token(self,i,e):
        if self.geometry:return self.geometry.token(i,e)
        kind,top,bottom,s=self.record(i)
        if kind==LEAF:return Token(kind,e,top,bottom,s,self.state(e,s).digest())
        require(kind in (BRANCH,SPINE_EXIT),"incorrect physical token type")
        value=self.meta.digest("values",self.meta.rank("internal",i)-1)
        child=NIL
        if kind==SPINE_EXIT:
            found=self.owner(e,bottom,s>>bottom)
            require(self.record(found)[0] in (LEAF,BRANCH),"recursively compressed physical spine child")
            child=self.label(found,e)
        return Token(kind,e,top,bottom,s,value,child)

    def _label(self,i,e):
        t=self.token(i,e)
        if t.kind==LEAF:return leaf(e,t.coordinate,t.value)
        if t.kind==BRANCH:return fork(e,t.top,t.coordinate,t.value)
        return spine(e,t.top,t.bottom,t.coordinate,t.child,t.value)

    def remember(self,i,e):
        digest=self.label(i,e)
        if digest in self.active:require(self.active[digest]==(i,e),"inconsistent reached token")
        else:self.active[digest]=(i,e)
        return digest

    def _cell(self,e,z,group):
        if self.geometry:return self.geometry.representative(e,z,group)
        owner=self.clock.previous(e,z,group)
        if owner is None:return None
        a,b=self.event_starts[owner],self.event_starts[owner+1]
        j=bisect_left(self.event_slots,group<<z,a,b)
        require(j<b and self.event_slots[j]>>z==group,"clock names a publication without that true prefix")
        s=self.event_slots[j];mask=self.meta.number("masks",j)
        upper=(mask>>z)<<z
        top=(upper&-upper).bit_length()-1 if upper else mask.bit_length()-1
        return self.owner(owner,top,s>>top),owner

    def representative(self,e,z,group):
        value=self.cell(e,z,group)
        return NIL if value is None else self.remember(*value)

    def point(self,e,k):
        s=self.target(e,k);value=self.state(e,s)
        proof=self.open(e,s)
        return [s,value.wire(),proof],value if k==value.name else None

    def release(self,e):
        head=self.heads[e];n=self.ends[e]
        return Release(e,n,head.slots,self.profile,self.common.raw_root(0,n) if n else TreeHash.empty,
                       self.meta.digest("chains",e),head.token)

    def issue_path(self,e):
        if e==self.epochs-1:return b""
        out=[]
        def sub(a,n):
            if not n&(n-1):return self.history.take(_rank(a+n,n)*32,32)
            k=split_size(n);return issue_join(sub(a,k),sub(a+k,n-k))
        def outside(a,n):
            v=sub(a,n);out.append(v);return v
        visit(self.epochs,[(e,e+1)],outside,lambda j:sub(j,1),issue_join)
        return b"".join(out)

    def batch(self,e,n,pin,questions):
        self.active.clear()
        try:
            release=self.release(e)
            require((n,pin)==(release.end,release.raw),"different original source horizon")
            windows=[];positions=set()
            for k,lo,hi,latest in questions:
                require(type(k) is bytes and 0<=lo<=hi<=n and type(latest) is bool,"invalid original request")
                point,body=self.point(e,k)
                fields=None
                if body is not None:
                    rank=1+self.meta.number("inverse",point[0])
                    p=self.common.page(rank,body.count,lo,hi,latest)
                    fields=[p.before,p.hits,p.after,p.hidden,p.ops]
                    positions.update(page_hits(p,lo,hi,latest))
                windows.append([point,fields])
            rows=sorted(positions)
            cut=SimpleNamespace(n=n,root=pin,subroot=self.common.raw_root)
            return [release.fields(),self.issue_path(e),windows,[self.common.raw(p) for p in rows],frontier(cut,rows)]
        finally:
            self.peak_active=max(self.peak_active,len(self.active))
            self.active.clear()


def verify(journal,release,questions,proof):
    from batch_spine_source import Cut, verify_cut
    fields,sides,windows,bodies,raw_sides=proof
    require(Release(*fields)==release and len(questions)==len(windows),"different historical publication request")
    verify_cut(journal,Cut(*fields),sides)
    groups=[]
    for (k,lo,hi,latest),window in zip(questions,windows,strict=True):
        groups.append(tuple(read_window(release.head(),release.end,k,lo,hi,latest,window)))
    positions=tuple(sorted({p for group in groups for p in group}))
    rows=dict(verify_raw_records(release.end,release.raw,positions,tuple(bodies),hashes(raw_sides)))
    return [[(p,rows[p]) for p in group] for group in groups]
