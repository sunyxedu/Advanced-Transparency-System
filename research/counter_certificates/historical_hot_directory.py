"""Compile a historical Patricia digest cache using only changed-key interactions and sampled static-side paths."""

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass

from balance_radix import Head
import bulk_patricia_source as disk
import bulk_patricia_timelines as native
import nested_binary_control as typed
from packed_digit_runs import require
from ct_balance_log import route
from ct_semantic_index import key_bytes
import external_prefix_caps as caps
from rfc_catalog_query import consistency_path,verify_consistency
import single_posting_merkle as pat


def at(versions,t):
    i=bisect_right(versions,t,key=lambda x:x[0]);require(i>0,'missing historical native value');return versions[i-1][1]


class FullHistory:
    """Offline reference. Projection below retains no pointer to this complete archive."""
    def __init__(self,folder):
        self.times=[t for t,_ in native.records(folder/'raw-cuts',disk.CUT)]
        self.roots=list(native.records(folder/'roots',native.ROOT));self.nodes=[None];self.versions=defaultdict(list)
        with disk.Reader(folder) as reader:
            for ptr,(bit,l,r,digest) in enumerate(native.records(folder/'nodes',native.NODE),1):
                if bit==256:
                    key,wire,pp=reader.record('leaf-data',disk.PAYLOAD,l-1);it=disk.item(wire);key=int.from_bytes(key,'big')
                    clock=bisect_right(self.times,it.ref.last);nid=bit,key
                    require(pat.leaf(key,typed.head(it)).digest==digest,'different native leaf')
                    value=(digest,wire,pp)
                else:
                    left=self.nodes[l];right=self.nodes[r];clock=max(left[0],right[0]);nid=(bit,(left[1][1]<<(256-left[1][0]))>>(256-bit))
                    require(pat.fork_hash(bit,left[-1],right[-1])==digest,'different native fork');value=digest
                prior=self.versions[nid];require(not prior or prior[-1][0]<clock,'duplicate or unordered native version')
                prior.append((clock,value));self.nodes.append((clock,nid,l,r,digest))

    def path_lower(self,budget,start=0,end=None):
        if end is None:end=len(self.roots)-1
        free={p for p,h in self.roots};depth=[0]*len(self.nodes);selected=0;proper=0
        for p in range(1,len(self.nodes)):
            time,(bit,_),l,r,_=self.nodes[p]
            if not start<time<=end or p in free or bit==256:continue
            proper+=1;d=1+max(depth[child] if self.nodes[child][0]==time else 0 for child in (l,r))
            if d>budget:selected+=1
            else:depth[p]=d
        return selected,proper


@dataclass(slots=True)
class Vertex:
    key:tuple
    birth:int
    children:tuple
    hot:int
    first:int
    unary_level:int=0


def active_links(vertices,root):
    """Invert each node's chronological parent intervals into two short child directories."""
    lists=defaultdict(list);earlier={}
    def visit(v,parent):
        data=vertices[v];cursor=parent
        while cursor is not None and vertices[cursor].birth>=data.birth:cursor=earlier[cursor]
        earlier[v]=cursor;p=parent;stop=native.MAX
        while p is not None:
            begin=max(data.birth,vertices[p].birth)
            if begin<stop:
                full=v[1]<<(256-v[0]);lists[p,pat.direction(full,p[0])].append((begin,v))
            if vertices[p].birth<=data.birth:break
            stop=vertices[p].birth;p=earlier[p]
        if p is None:lists[None,0].append((data.birth,v))
        for child in data.children:visit(child,v)
    if root is not None:visit(root,None)
    for links in lists.values():links.sort();require(all(a[0]<b[0] for a,b in zip(links,links[1:])),'concurrent native child replacements')
    return dict(lists)


class Cache:
    def __init__(self,full,start,end,budget,max_keys=1):
        require(0<=start<end<len(full.roots) and budget>=0 and max_keys>=1,'bad historical cache interval')
        self.start,self.end,self.budget,self.cap=start,end,budget,max_keys
        self.root_heads=tuple(h for _,h in full.roots[start:end+1]);self.vertices={};self.stored={};self.base={};self.leaf={}
        root_ptr=full.roots[end][0]
        def construct(p):
            _,v,l,r,_=full.nodes[p];hist=full.versions[v];i=bisect_right(hist,start,key=lambda x:x[0]);j=bisect_right(hist,end,key=lambda x:x[0])
            if v[0]==256:
                chosen=hist[max(0,i-1):j];self.leaf[v]=tuple(chosen);children=();hot=int(i<j);first=hist[i][0] if i<j else native.MAX
            else:
                a=construct(l);b=construct(r);children=(a,b);hot=self.vertices[a].hot+self.vertices[b].hot
                first=min(self.vertices[a].first,self.vertices[b].first)
                if i:self.base[v]=hist[i-1][1]
            self.vertices[v]=Vertex(v,hist[0][0],children,hot,first);return v
        root=construct(root_ptr) if root_ptr else None
        self.links=active_links(self.vertices,root)
        self.fixed_root=root if root is not None and self.vertices[root].birth<=start else None
        hist_max=0;unary={};interactions={}
        def annotate(v,level,joins):
            nonlocal hist_max
            g=self.vertices[v]
            if not g.children:hist_max=max(hist_max,joins);return
            a,b=g.children;hot_a,hot_b=self.vertices[a].hot,self.vertices[b].hot
            count=int(hot_a>0)+int(hot_b>0)
            if count:
                h=full.versions[v];i=bisect_right(h,start,key=lambda z:z[0]);j=bisect_right(h,end,key=lambda z:z[0])
                if count==2:joins+=1;interactions[v]=h[i:j]
                else:level+=1;g.unary_level=level;unary[v]=h[i:j]
            annotate(a,level,joins);annotate(b,level,joins)
        if root is not None:annotate(root,0,0)
        def bounds(v):
            g=self.vertices[v]
            if not g.children:return [int(g.hot>0),0]
            a,b=map(bounds,g.children);out=[int(g.hot>0)]
            for k in range(1,min(max_keys,len(a)+len(b)-2)+1):
                out.append(max(a[i]+b[k-i] for i in range(max(0,k-len(b)+1),min(k,len(a)-1)+1)))
            return out
        self.hot=0 if root is None else self.vertices[root].hot
        self.frontier=max(bounds(root)[1:],default=0) if root is not None else 0
        require(self.frontier<=min(self.hot,max_keys*(hist_max+1)),'inconsistent final hot frontier bound')
        self.step=budget//self.frontier+1 if self.frontier else 1
        weights=defaultdict(int)
        for v,h in unary.items():
            if v!=self.fixed_root:weights[self.vertices[v].unary_level%self.step]+=len(h)
        candidates=range(min(self.step,len(weights)+1));residue=min(candidates,key=lambda r:weights.get(r,0)) if candidates else 0
        self.new_interaction=sum(len(h) for v,h in interactions.items() if v!=self.fixed_root)
        self.total_unary=sum(len(h) for v,h in unary.items() if v!=self.fixed_root)
        self.sampled_unary=0
        for key,h in {**interactions,**unary}.items():
            if key==self.fixed_root:continue
            if key in interactions or self.vertices[key].unary_level%self.step==residue:
                prior=[(start,self.base[key])] if key in self.base else []
                self.stored[key]=tuple(prior+h)
                self.sampled_unary+=len(h) if key in unary else 0
        require(self.sampled_unary*self.step<=self.total_unary,'wrong unary residue')
        self.metrics=dict(hot_keys=self.hot,largest_hot_joint_frontier=self.frontier,interaction_height=hist_max,
                          period=self.step,base_directory_digests=len(self.base),retained_interaction_versions=self.new_interaction,
                          changed_unary_versions=self.total_unary,retained_unary_versions=self.sampled_unary,
                          topology_intervals=sum(map(len,self.links.values())),leaf_value_entries=sum(map(len,self.leaf.values())))

    def digest(self,v,t):
        g=self.vertices[v]
        if not g.children:return at(self.leaf[v],t)[0],0
        if v==self.fixed_root:return self.root_heads[t-self.start],0
        if g.first>t:return self.base[v],0
        if v in self.stored:return at(self.stored[v],t),0
        a,b=g.children;changing=0 if self.vertices[a].hot else 1
        require(bool(self.vertices[a].hot)^bool(self.vertices[b].hot),'uncached interaction branch')
        dyn=at(self.links[v,changing],t);still=at(self.links[v,1-changing],t);part,num=self.digest(dyn,t)
        background=at(self.leaf[still],t)[0] if still[0]==256 else self.base[still]
        left,right=(part,background) if changing==0 else (background,part)
        return pat.fork_hash(v[0],left,right),num+1

    def evidence(self,t,keys):
        require(self.start<=t<=self.end and 0<len(keys)<=self.cap and len(set(keys))==len(keys),'out-of-scope cache request')
        if not self.links or self.links[None,0][0][0]>t:return None,0
        def visit(v,asked):
            if not asked:
                h,w=self.digest(v,t);return h,w
            if v[0]==256:
                _,wire,_=at(self.leaf[v],t);return [v[1].to_bytes(32,'big'),typed.head(disk.item(wire)).encode()[1:]],0
            left=at(self.links[v,0],t);right=at(self.links[v,1],t);a=[];b=[]
            for k in asked:(b if pat.direction(k,v[0]) else a).append(k)
            l,x=visit(left,a);r,y=visit(right,b);return [v[0],l,r],x+y
        packet,w=visit(at(self.links[None,0],t),keys)
        require(w<=self.budget,'too many fresh directory hashes');return packet,w

    def window_proof(self,t,source_size,requests,posting_store):
        names=sorted({k for _,_,k,_,_,_ in requests});keys=[route(k) for k in names];proof,hashes=self.evidence(t,keys)
        resolved={}
        for k in keys:
            v=(256,k);resolved[k]=at(self.leaf[v],t) if v in self.leaf and self.leaf[v][0][0]<=t else None
        windows=[]
        for pin,h,name,lo,hi,last in requests:
            require(0<=lo<=hi<=pin<=source_size and type(last)is bool,'invalid historical hot window')
            result=resolved[route(name)];ptr=result[2] if result else 0
            changes,raw=posting_store.posting_evidence(ptr,lo,hi,last)
            windows.append([changes,raw,b''.join(consistency_path(disk.RawCut(posting_store,source_size),pin))])
        return caps.encode([b'BThot001',proof,[resolved[k][1] if resolved[k] else None for k in keys],windows]),hashes


def verify(root,keys,proof):
    results={}
    if proof is None:
        require(root==pat.EMPTY,'false historical empty dictionary');return dict.fromkeys(keys)
    def visit(q,node,prior):
        if not q:
            require(type(node)is bytes and len(node)==32,'bad hidden native child');return node
        require(type(node)is list,'missing opened native path')
        if len(node)==2:
            raw,h=node;require(type(raw)is bytes and len(raw)==32,'invalid original route')
            k=int.from_bytes(raw,'big');head=Head(*disk.HEAD.unpack(h))
            for point in q:results[point]=head if point==k else None
            return pat.leaf(k,head).digest
        require(len(node)==3 and type(node[0])is int and prior<node[0]<256,'incorrect native branch')
        bit,left,right=node;a=[];b=[]
        for k in q:(b if pat.direction(k,bit) else a).append(k)
        return pat.fork_hash(bit,visit(a,left,bit),visit(b,right,bit))
    require(visit(keys,proof,-1)==root,'different authenticated old native directory');return results


def verify_windows(state,requests,packet):
    tag,proof,items,windows=caps.decode(packet);names=sorted({k for _,_,k,_,_,_ in requests});keys=[route(k) for k in names]
    require(tag==b'BThot001' and len(set(keys))==len(keys)==len(items) and all(key_bytes(k) for k in names)
            and len(windows)==len(requests),'different historical batch')
    heads=verify(state.mapping,keys,proof);roots={}
    for k,encoded in zip(keys,items,strict=True):
        v=None if encoded is None else disk.item(encoded)
        require(typed.head(v)==heads[k] and (v is None or v.ref.last<state.size),'unattached native key history')
        roots[k]=v.ref if v else None
    result=[]
    for (pin,h,name,lo,hi,last),(changes,raw,side) in zip(requests,windows,strict=True):
        require(all(type(i)is int for i in (pin,lo,hi)) and 0<=lo<=hi<=pin<=state.size and type(last)is bool
                and type(side)is bytes and len(side)%32==0,'invalid old raw window')
        verify_consistency(pin,state.size,h,state.raw,tuple(side[i:i+32] for i in range(0,len(side),32)))
        result.append(disk.posting_read(roots[route(name)],lo,hi,last,changes,raw))
    return tuple(result)
