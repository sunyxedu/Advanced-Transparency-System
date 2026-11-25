"""Physical single-root historical AVL and native POST archive using the original shared names/raw tables."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import ExitStack
from functools import cached_property
from hashlib import sha256
from itertools import accumulate
from pathlib import Path
from types import SimpleNamespace
from time import process_time

from catalog_splice_storage import COMMON
from check_carry_splice_source import archive_input
from check_catalog_splice_source import OUT as PRIOR
from external_prefix_caps import encode
from grouped_incidence_avl import Pin
from incidence_directory import key_id
from incidence_merkle import EMPTY,word
from incidence_storage import Builder as NativeBuilder,DiskNode,Numbers
from incidence_implicit_posting import Policy,Posting
from packed_digit_runs import require
from vindex_dated_storage import _Sections,_packed,_write,_rank
from native_parent_words import present
from vindex_external_audit import SourceValues


MAGIC=b"GAvFile1"


class Build:
    def __init__(self,names,neighbors,policy=None,row_heads=False):
        self.names=names
        self.by_name={k:i for i,k in enumerate(names)}
        self.post=NativeBuilder([])
        self.rows={};self.branches={};self.fences={}
        self.cols=defaultdict(list);self.forks=bytearray()
        self.neighbors=neighbors
        self.policy=policy
        self.row_heads=row_heads;self.mask=[];self.historical_posts=bytearray()

    def add(self,col,value):
        self.cols[col].append(value)

    def intern(self,v):
        if v is None:return 0
        h=v.cached
        if v.h==1:
            if h not in self.rows:
                self.rows[h]=2*len(self.rows)+1
                self.add("rk",self.by_name[v.name]);self.add("rn",v.n)
                if self.policy is None:self.add("rp",self.post.posting(v.post))
                elif self.row_heads:
                    # A complete perfect root already has the same directly addressable native word.
                    missing=(v.n>1 and not (v.n&(v.n-1)==0 and v.n>=self.policy.threshold(v.n))
                             or v.n==1 and self.row_heads=="all")
                    self.mask.append(int(missing))
                    if missing:self.historical_posts.extend(v.post.digest)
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

    def write(self,path,identity,snaps,positions,raw,standalone):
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
        if standalone:
            sections["names"]=(b"".join(self.names),[])
            sections["offset"]=_packed(accumulate(map(len,self.names),initial=0))
        if self.policy:
            for k in ("pa","pb","rp"):del sections[k]
            sections.update(self.policy.build(SimpleNamespace(positions=positions),self.names,lambda k:k,raw))
        if self.row_heads:
            sections["row_head"]=_rank(self.mask)
            words=bytes(self.historical_posts)
            if self.row_heads=="all" and words:
                identifiers={}
                refs=[]
                for start in range(0,len(words),32):
                    value=words[start:start+32]
                    refs.append(identifiers.setdefault(value,len(identifiers)))
                codes=_packed(refs)
                if len(codes[0])+32*len(identifiers)<len(words):
                    sections["row_head_ids"]=codes
                    words=b"".join(identifiers)
            sections["row_head_hash"]=(words,[])
        return _write(path,MAGIC,[identity,int(self.neighbors),len(self.names),len(snaps),
                                  self.policy.name if self.policy else None,standalone,*([True] if self.row_heads else [])],sections)


class MaterializedRoot(Posting):
    def __init__(self,db,key,n,rank):
        super().__init__(db,key,0,n)
        self.rank=rank

    @cached_property
    def digest(self):
        self.db.row_head_reads+=1
        i=self.db.table.number("row_head_ids",self.rank) if "row_head_ids" in self.db.table.tables else self.rank
        return self.db.table.digest("row_head_hash",i)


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
    def post(self):
        if self.reader.policy:
            db=self.reader
            if db.row_heads:
                yes,i=present(db.table,"row_head",self.i)
                if yes: return MaterializedRoot(db,self.col("rk"),self.n,i-1)
            return Posting(db,self.col("rk"),0,self.n)
        return DiskNode(self.reader,"post",self.col("rp"))

    @cached_property
    def left(self):return self.reader.at(self.col("fa")) if not self.leaf else None

    @cached_property
    def right(self):return self.reader.at(self.col("fb")) if not self.leaf else None

    @cached_property
    def cached(self):
        return (sha256(b"GrpAvRow"+key_id(self.name)+word(self.n)+self.post.digest).digest()
                if self.leaf else self.reader.table.digest("fork",self.i))


class RawAccess:
    def __init__(self,source):
        self.source=source;self.calls=0

    def subroot(self,p,w):
        self.calls+=1
        return self.source.subroot(p,w)


class Store:
    def __init__(self,case,path,identity):
        self.stack=ExitStack()
        try:
            self.table=_Sections(path,(MAGIC,),mapped=True)
            self.stack.callback(self.table.close)
            tag,self.neighbors,self.d,self.e,*extra=self.table.config
            policy_name,standalone=(extra[:2] if extra else (None,False))
            self.row_heads=bool(len(extra)>2 and extra[2])
            self.row_head_reads=0
            self.policy=Policy(policy_name) if policy_name is not None else None
            self.post_leaves=self.post_joins=self.post_cache_hits=0
            require(tag==identity,"different archive")
            if standalone:self.common=self.table
            else:
                self.common=_Sections(PRIOR/case/"common",(COMMON,),mapped=True)
                self.stack.callback(self.common.close)
            raw=SourceValues(PRIOR/case,existing=True)
            self.stack.callback(raw.close)
            self.raw=RawAccess(raw)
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

    def for_row(self,v):
        i=v.col("rk")
        a,b=self.table.number("ploc",i),self.table.number("ploc",i+1)
        return Numbers(self.table,"pos",a,b-a)

    def snapshot(self,i):
        v=self.at(self.table.number("root",i))
        pin=Pin(*(self.table.number(f,i) for f in ("through","keys","touches","occurrences")),
                v.h if v else 0,v.cached if v else EMPTY)
        return pin,v


def price(case,snaps,positions,asks,path,*,neighbors,posting_cache=None,standalone=False,row_heads=False):
    if neighbors:import grouped_incidence_neighbor_query as q
    else:import grouped_incidence_query as q
    original,_=archive_input(PRIOR/case)
    require(dict(positions)==original,"different raw locator inventory")
    identity=sha256(encode([MAGIC,case,neighbors,[p.fields() for p,_ in snaps]])).digest()
    policy=Policy(posting_cache) if posting_cache is not None else None
    writer=Build(list(original),neighbors,policy,row_heads)
    raw=SourceValues(PRIOR/case,existing=True)
    try:sizes=writer.write(path,identity,snaps,positions,raw,standalone)
    finally:raw.close()
    require(path.stat().st_size==sum(sizes.values()),"physical storage accounting")
    disk=Store(case,path,identity)
    work=[];cpu=0
    try:
        for e,(known,_) in enumerate(snaps):
            actual,_=disk.snapshot(e);require(actual==known,"different physically stored historical map")
        for e,t,k,lo,hi,last,ps,bodies,_ in asks:
            disk.post_leaves=disk.post_joins=disk.post_cache_hits=disk.row_head_reads=0;disk.raw.calls=0
            before=process_time()
            actual,root=disk.snapshot(e)
            wire,found,_=q.serve(actual,root,disk,t,k,lo,hi,latest=last)
            cpu+=process_time()-before
            work.append((disk.post_leaves,disk.post_joins,disk.post_cache_hits,disk.raw.calls,disk.row_head_reads))
            golden,_,_=q.serve(snaps[e][0],snaps[e][1],positions,t,k,lo,hi,latest=last)
            require(wire==golden and found==ps and q.read(actual,t,k,lo,hi,wire,bodies,latest=last)==list(zip(ps,bodies,strict=True)),
                    "disk archive changed the old answer")
        common_post=None
        if policy:
            section=disk.table.tables["post"]
            common_post=sha256(disk.table.take(section[0],section[1])).hexdigest()
    finally:disk.stack.close()
    raw_files={f:(PRIOR/case/f).stat().st_size for f in ("raw.frames","raw.offsets","raw.perfect")}
    return dict(posting_policy=posting_cache,materialized_row_heads=row_heads,standalone_names=standalone,common_raw_files=raw_files,
                directory_plus_shared_raw_bytes=path.stat().st_size+sum(raw_files.values()),
                common_post_sha256=common_post,old_query_generation_cpu_s=cpu,
                serving=dict(queries=len(work),lookup_raw_leaf_reads=sum(x[0] for x in work),
                             fresh_posting_joins=sum(x[1] for x in work),peak_fresh_posting_joins=max(x[1] for x in work),
                             cached_posting_digests=sum(x[2] for x in work),actual_all_raw_digest_lookups=sum(x[3] for x in work),
                             row_head_handle_reads=sum(x[4] for x in work)),
                file_bytes=path.stat().st_size,sections=sizes,directory_forks=len(writer.branches),
                native_post_forks=len(writer.post.ids["post"]),directory_row_versions=len(writer.rows),
                retained_keys=len(original),verified_old_roots=len(snaps),reopened_original_queries=len(asks),
                optional_unauthenticated_routing_hint_bytes=sizes["pivot"] if neighbors else 0)
