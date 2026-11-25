"""Physical single-root historical AVL and native POST archive using the original shared names/raw tables."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import ExitStack
from functools import cached_property
from hashlib import sha256
from itertools import accumulate
from pathlib import Path

from catalog_splice_storage import COMMON
from check_carry_splice_source import archive_input
from check_catalog_splice_source import OUT as PRIOR
from external_prefix_caps import encode
from grouped_incidence_avl import Pin
from incidence_directory import key_id
from incidence_merkle import EMPTY,word
from incidence_storage import Builder as NativeBuilder,DiskNode,Numbers
from packed_digit_runs import require
from vindex_dated_storage import _Sections,_packed,_write
from vindex_external_audit import SourceValues


MAGIC=b"GAvFile1"


class Build:
    def __init__(self,names,neighbors):
        self.names=names
        self.by_name={k:i for i,k in enumerate(names)}
        self.post=NativeBuilder([])
        self.rows={};self.branches={};self.fences={}
        self.cols=defaultdict(list);self.forks=bytearray()
        self.neighbors=neighbors

    def add(self,col,value):
        self.cols[col].append(value)

    def intern(self,v):
        if v is None:return 0
        h=v.cached
        if v.h==1:
            if h not in self.rows:
                self.rows[h]=2*len(self.rows)+1
                self.add("rk",self.by_name[v.name]);self.add("rn",v.n);self.add("rp",self.post.posting(v.post))
            return self.rows[h]
        if h not in self.branches:
            a,b=self.intern(v.left),self.intern(v.right)
            self.branches[h]=2*(len(self.branches)+1);self.forks.extend(h)
            if self.neighbors:
                pivot=self.by_name[v.name]
            else:
                if v.name not in self.fences:
                    k=bisect_left(self.names,v.name)
                    require(k<len(self.names) and self.names[k].startswith(v.name),"no source name for separator")
                    self.fences[v.name]=len(self.fences)
                    self.add("prefix_key",k);self.add("prefix_len",len(v.name))
                pivot=self.fences[v.name]
            self.add("fa",a);self.add("fb",b);self.add("fh",v.h);self.add("pivot",pivot)
        return self.branches[h]

    def write(self,path,identity,snaps,positions):
        for pin,root in snaps:
            self.add("root",self.intern(root))
            for field in ("through","keys","touches","occurrences"):self.add(field,getattr(pin,field))
        lists=[positions[k] for k in self.names]
        self.cols["ploc"]=list(accumulate(map(len,lists),initial=0))
        self.cols["pos"]=[p for ps in lists for p in ps]
        sections={k:_packed(self.cols[k]) for k in ("rk","rn","rp","fa","fb","fh","pivot","prefix_key","prefix_len","root",
                                                     "through","keys","touches","occurrences","ploc","pos")}
        sections.update(pa=_packed(self.post.cols["pa"]),pb=_packed(self.post.cols["pb"]),
                        post=(bytes(self.post.words["post"]),[]),fork=(bytes(self.forks),[]))
        return _write(path,MAGIC,[identity,int(self.neighbors),len(self.names),len(snaps)],sections)


class Tree:
    def __init__(self,r,ref):
        self.reader=r;self.leaf=bool(ref%2);self.i=ref//2-(not self.leaf)

    def col(self,k):return self.reader.table.number(k,self.i)

    @cached_property
    def h(self):return 1 if self.leaf else self.col("fh")

    @cached_property
    def name(self):
        if self.leaf:return self.reader.name(self.col("rk"))
        ref=self.col("pivot")
        if self.reader.neighbors:return self.reader.name(ref)
        table=self.reader.table
        return self.reader.name(table.number("prefix_key",ref))[:table.number("prefix_len",ref)]

    @cached_property
    def n(self):return self.col("rn")

    @cached_property
    def post(self):return DiskNode(self.reader,"post",self.col("rp"))

    @cached_property
    def left(self):return self.reader.at(self.col("fa")) if not self.leaf else None

    @cached_property
    def right(self):return self.reader.at(self.col("fb")) if not self.leaf else None

    @cached_property
    def cached(self):
        return (sha256(b"GrpAvRow"+key_id(self.name)+word(self.n)+self.post.digest).digest()
                if self.leaf else self.reader.table.digest("fork",self.i))


class Store:
    def __init__(self,case,path,identity):
        self.stack=ExitStack()
        try:
            self.table=_Sections(path,(MAGIC,),mapped=True)
            self.stack.callback(self.table.close)
            tag,self.neighbors,self.d,self.e=self.table.config
            require(tag==identity,"different archive")
            self.common=_Sections(PRIOR/case/"common",(COMMON,),mapped=True)
            self.stack.callback(self.common.close)
            self.raw=SourceValues(PRIOR/case,existing=True)
            self.stack.callback(self.raw.close)
        except BaseException:
            self.stack.close();raise

    def name(self,i):
        a,b=self.common.number("offset",i),self.common.number("offset",i+1)
        return self.common.take(self.common.tables["names"][0]+a,b-a)

    def at(self,i):
        return Tree(self,i) if i else None

    def __getitem__(self,key):
        lo,hi=0,self.d
        while lo<hi:
            m=(lo+hi)//2
            if self.name(m)<key:lo=m+1
            else:hi=m
        require(lo<self.d and self.name(lo)==key,"source name missing")
        a,b=self.table.number("ploc",lo),self.table.number("ploc",lo+1)
        return Numbers(self.table,"pos",a,b-a)

    def snapshot(self,i):
        v=self.at(self.table.number("root",i))
        pin=Pin(*(self.table.number(f,i) for f in ("through","keys","touches","occurrences")),
                v.h if v else 0,v.cached if v else EMPTY)
        return pin,v


def price(case,snaps,positions,asks,path,*,neighbors):
    if neighbors:import grouped_incidence_neighbor_query as q
    else:import grouped_incidence_query as q
    original,_=archive_input(PRIOR/case)
    require(dict(positions)==original,"different raw locator inventory")
    identity=sha256(encode([MAGIC,case,neighbors,[p.fields() for p,_ in snaps]])).digest()
    writer=Build(list(original),neighbors)
    sizes=writer.write(path,identity,snaps,positions)
    require(path.stat().st_size==sum(sizes.values()),"physical storage accounting")
    disk=Store(case,path,identity)
    try:
        for e,(known,_) in enumerate(snaps):
            actual,_=disk.snapshot(e);require(actual==known,"different physically stored historical map")
        for e,t,k,lo,hi,last,ps,bodies,_ in asks:
            actual,root=disk.snapshot(e)
            wire,found,_=q.serve(actual,root,disk,t,k,lo,hi,latest=last)
            golden,_,_=q.serve(snaps[e][0],snaps[e][1],positions,t,k,lo,hi,latest=last)
            require(wire==golden and found==ps and q.read(actual,t,k,lo,hi,wire,bodies,latest=last)==list(zip(ps,bodies,strict=True)),
                    "disk archive changed the old answer")
    finally:disk.stack.close()
    return dict(file_bytes=path.stat().st_size,sections=sizes,directory_forks=len(writer.branches),
                native_post_forks=len(writer.post.ids["post"]),directory_row_versions=len(writer.rows),
                retained_keys=len(original),verified_old_roots=len(snaps),reopened_original_queries=len(asks),
                optional_unauthenticated_routing_hint_bytes=sizes["pivot"] if neighbors else 0)
