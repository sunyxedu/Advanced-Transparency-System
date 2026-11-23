"""Conditional original-position summaries over complete entering states with shared, convergent future executions."""

from bisect import bisect_left,bisect_right
from dataclasses import dataclass
from hashlib import sha256

from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
import rfc_source_batch as rfc


EMPTY=sha256(b'CFempty1').digest(); ZERO=bytes(32)


def seal(tag,*values):return sha256(tag+caps.encode(values)).digest()


def valid_key(x):return type(x)is bytes and len(x)>0


def event(key,pos,truth,tail):return seal(b'CFentry1',key,pos,truth,tail)


class Table:
    def __init__(self,tag,rows):
        self.tag=tag;self.rows=rows;self.tree=Directory(TreeHash,True)
        for row in rows:self.tree.append_leaf(TreeHash.leaf(tag+caps.encode(row)))
        self.root=self.tree.root()

    def proof(self,i):return [i,self.rows[i],list(inclusion_path(self.tree.at(len(self.rows)),i))]


def open_row(tag,count,root,proof):
    i,row,path=proof;verify_inclusion(count,i,TreeHash.leaf(tag+caps.encode(row)),root,tuple(path));return i,row


@dataclass
class Group:
    children: tuple
    output: list
    minimum: int


@dataclass
class Recipe:
    policy: bytes
    start: int
    end: int
    raw_before: bytes
    raw_after: bytes
    entries: tuple
    groups: list
    sinks: dict

    def canonical(self):
        # All public numbering, including tie order between independent simultaneous merges, is determined from the input origins.
        n=len(self.entries);rows=[None]*(n);mapping={};sinks=[]
        for state,root in sorted(self.sinks.items()):
            stack=[(root,False)]
            while stack:
                v,done=stack.pop();group=self.groups[v]
                children=sorted(group.children,key=lambda u:self.groups[u].minimum)
                if children and not done:
                    stack.append((v,True));stack.extend((u,False) for u in reversed(children));continue
                row=[tuple(mapping[u] for u in children),tuple(group.output)]
                if not children:at=group.minimum;rows[at]=row
                else:at=len(rows);rows.append(row)
                mapping[v]=at
            sinks.append([state,mapping[root]])
        require(len(mapping)==len(self.groups) and all(v is not None for v in rows),'incomplete original conditional merge tree')
        return (self.policy,self.start,self.end,self.raw_before,self.raw_after,self.entries,rows,sinks)

    def digest(self):return seal(b'CFrecipe',*self.canonical())


def compile_rows(policy,records,entries,step,*,start=0,prior=(),raw_before=TreeHash.empty):
    """step takes complete state, absolute position and authenticated raw bytes; correctness relies on its determinism."""
    it=tuple(sorted(entries));require(it and len(set(it))==len(it) and all(type(x)is bytes for x in it),'invalid initial context domain')
    require(type(policy)is bytes and len(policy)==32 and type(start)is int and 0<=start<1<<64,'invalid immutable block identity')
    widths=[1<<j for j in reversed(range(start.bit_length())) if start>>j&1]
    require(len(widths)==len(prior) and rfc.fold(tuple(prior))==raw_before,'wrong preceding raw commitment')
    peaks=list(zip(widths,prior,strict=True));end=start;groups=[Group((),[],j) for j in range(len(it))];cur={s:i for i,s in enumerate(it)}
    calls=incidences=0;peak=len(cur)
    for record in records:
        require(type(record)is bytes and end+1<1<<64,'invalid original raw record');h=TreeHash.leaf(record);rfc.push_aligned(peaks,1,h);nxt={}
        for state,g in cur.items():
            after,outputs=step(state,end,record);require(type(after)is bytes,'noncanonical full exit state')
            labels=tuple(dict.fromkeys(outputs));require(all(valid_key(k) for k in labels),'invalid mapper output label')
            if labels:groups[g].output.append((end,h,tuple(sorted(labels))))
            incidences+=len(labels);calls+=1;nxt.setdefault(after,[]).append(g)
        cur={}
        for state,children in nxt.items():
            if len(children)==1:g=children[0]
            else:
                g=len(groups);groups.append(Group(tuple(children),[],min(groups[z].minimum for z in children)))
            cur[state]=g
        peak=max(peak,len(cur));end+=1
    recipe=Recipe(policy,start,end,raw_before,rfc.fold([h for _,h in peaks]),it,groups,cur)
    return recipe,dict(transition_calls=calls,shared_emitted_incidences=incidences,largest_live_frontier=peak,merge_tree_groups=len(groups)),tuple(h for _,h in peaks)


def compose(left,right):
    """Compose two already-authenticated recipes without executing even one raw transition."""
    require(left.policy==right.policy and left.end==right.start and left.raw_after==right.raw_before,'unlinked immutable source blocks')
    require(set(left.sinks)<=set(right.entries),'right block does not license all reached left exit states')
    groups=[Group(g.children,list(g.output),g.minimum) for g in left.groups];remap={};n=len(right.entries)
    for v,g in enumerate(right.groups):
        if v<n:at=left.sinks.get(right.entries[v])
        else:
            ch=tuple(remap[u] for u in g.children if u in remap)
            if not ch:continue
            if len(ch)==1:at=ch[0]
            else:at=len(groups);groups.append(Group(ch,[],min(groups[u].minimum for u in ch)))
        if at is not None:groups[at].output.extend(g.output);remap[v]=at
    return Recipe(left.policy,left.start,right.end,left.raw_before,right.raw_after,left.entries,groups,
                  {s:remap[v] for s,v in right.sinks.items() if v in remap})



class Archive:
    def __init__(self,recipe):
        self.policy=recipe.policy;self.start,self.end=recipe.start,recipe.end
        self.entries=recipe.entries;count=len(recipe.entries)
        _,_,_,_,_,_,groups,sinks=recipe.canonical();span=[None]*len(groups);entries=[None]*count;rank=0
        flow=[]
        for end_state,root in sinks:
            work=[(root,False)]
            while work:
                v,done=work.pop();children,labels=groups[v]
                if done:
                    span[v]=(span[v][0],rank);flow.append((v,False));continue
                span[v]=(rank,None);flow.append((v,True));work.append((v,True))
                if children:work.extend((c,False) for c in reversed(children))
                else:entries[v]=[recipe.entries[v],rank,end_state];rank+=1
        require(rank==count,'missing input origin');self.context=Table(b'CFstate1',entries)
        self.events=[];self.chains=[];self.parent=[];current={};prior=[];runs={}
        def mark(key,x,z):
            arr=runs.setdefault(key,[])
            if arr and arr[-1][0]==x:arr.pop()
            previous=arr[-1][1] if arr else -1
            if z!=previous:arr.append((x,z))
        for v,enter in flow:
            lo,hi=span[v];labels=groups[v][1]
            if not enter:
                saved=prior.pop()
                for key,old in saved.items():current[key]=old;mark(key,hi,old)
                continue
            saved={};prior.append(saved)
            for pos,h,keys in reversed(labels):
                for key in keys:
                    nex=current.get(key,-1);saved.setdefault(key,nex);tail=EMPTY if nex<0 else self.chains[nex];idx=len(self.events)
                    self.events.append([key,lo,hi,pos,h,tail]);self.parent.append(nex);self.chains.append(event(key,pos,h,tail));current[key]=idx
            for key in saved:mark(key,lo,current[key])
        require(not prior,'unclosed context ancestry')
        rows=list(self.events);self.seeds={}
        for key,arr in sorted(runs.items()):
            segments=[v for v in arr if v[0]<count]
            if not segments or segments[0][0]:segments.insert(0,(0,-1))
            local=[]
            for i,(lo,ptr) in enumerate(segments):
                hi=segments[i+1][0] if i+1<len(segments) else count
                require(lo<hi,'empty seed span');local.append((lo,ptr,len(rows)))
                rows.append([key,lo,hi,-1,ZERO,EMPTY if ptr<0 else self.chains[ptr]])
            self.seeds[key]=local
        self.cuts=Table(b'CFbound1',rows);self.keys=Table(b'CFkeys01',sorted(runs));self._index()
        self.header=[b'CFblock1',recipe.policy,recipe.start,recipe.end,recipe.raw_before,recipe.raw_after,recipe.digest(),
                     count,self.context.root,len(rows),self.cuts.root,len(self.keys.rows),self.keys.root]

    def _index(self):
        # HLD of next-event edges, with forward time increasing towards a root; auxiliary only for the producer.
        n=len(self.events);subsize=[1]*n;heavy=[-1]*n;self.ch=[];self.index=[None]*n
        for v in reversed(range(n)):
            p=self.parent[v]
            if p>=0:
                subsize[p]+=subsize[v]
                if heavy[p]<0 or subsize[v]>subsize[heavy[p]]:heavy[p]=v
        for v,p in enumerate(self.parent):
            if p>=0 and heavy[p]==v:continue
            cur=v;chain=[]
            while cur>=0:chain.append(cur);cur=heavy[cur]
            chain.reverse();k=len(self.ch)
            for i,w in enumerate(chain):self.index[w]=(k,i)
            self.ch.append(([self.events[w][3] for w in chain],chain))

    def predecessor(self,first,when):
        if first<0 or self.events[first][3]>=when:return -1
        v=first
        while True:
            chain,at=self.index[v];times,items=self.ch[chain];top=items[-1]
            if times[-1]>=when:return items[bisect_left(times,when,at)-1]
            parent=self.parent[top]
            if parent<0 or self.events[parent][3]>=when:return top
            v=parent

    def proof(self,state,key,lo,hi,latest,body):
        require(self.start<=lo<=hi<=self.end and type(latest)is bool and valid_key(key),'invalid conditional window')
        at=bisect_left(self.entries,state);require(at<len(self.entries) and self.entries[at]==state,'unlicensed initial state')
        ctx=self.context.proof(at);rank=ctx[1][1]
        if key not in self.seeds:
            j=bisect_left(self.keys.rows,key);edges=[self.keys.proof(k) for k in (j-1,j) if 0<=k<len(self.keys.rows)]
            return caps.encode([b'CFnone01',ctx,edges])
        spans=self.seeds[key];_,first,sentinel=spans[bisect_right(spans,rank,key=lambda x:x[0])-1]
        pred=self.predecessor(first,hi if latest else lo);p=sentinel if pred<0 else pred
        nxt=first if pred<0 else self.parent[pred];result=[]
        if latest:
            if pred>=0 and self.events[pred][3]>=lo:result.append([self.events[pred][3],body(self.events[pred][3])])
        else:
            while nxt>=0 and self.events[nxt][3]<hi:
                v=self.events[nxt];result.append([v[3],body(v[3])]);nxt=self.parent[nxt]
        guard=self.events[nxt][3:] if nxt>=0 else None
        return caps.encode([b'CFwindow',ctx,self.cuts.proof(p),result,guard])


def verify(header,state,key,lo,hi,latest,packet):
    tag,policy,start,end,raw_before,raw_after,recipe,A,ca,R,rows,D,keys=header
    require(tag==b'CFblock1' and start<=lo<=hi<=end and type(latest)is bool and valid_key(key),'invalid conditional source request')
    obj=caps.decode(packet);kind,ctx=obj[:2];_,(given,rank,exit_state)=open_row(b'CFstate1',A,ca,ctx)
    require(type(state)is bytes and given==state and type(rank)is int and 0<=rank<A,'different conditional entry')
    if kind==b'CFnone01':
        require(len(obj)==3,'malformed global key absence');neighbors=[open_row(b'CFkeys01',D,keys,v) for v in obj[2]]
        if not neighbors:require(D==0 and keys==TreeHash.empty,'missing key bounds')
        elif len(neighbors)==1:
            i,k=neighbors[0];require((i==0 and key<k) or (i==D-1 and key>k),'invalid endpoint key absence')
        else:require(len(neighbors)==2 and neighbors[0][0]+1==neighbors[1][0] and neighbors[0][1]<key<neighbors[1][1],'invalid interior key absence')
        return (),exit_state
    require(kind==b'CFwindow' and len(obj)==5,'malformed conditional chain');_,_,lookup,result,guard=obj
    _,(k,l,r,pos,truth,head)=open_row(b'CFbound1',R,rows,lookup);boundary=hi if latest else lo
    require(k==key and l<=rank<r and (pos==-1 or start<=pos<boundary),'different event coverage or predecessor time')
    if guard is None:h=EMPTY;after=end
    else:
        after,raw,tail=guard;require(type(after)is int and hi<=after<end and len(raw)==len(tail)==32,'wrong original successor boundary');h=event(key,after,raw,tail)
    if latest:
        require(h==head,'unattached successor of latest candidate')
        if lo<=pos<hi:
            require(len(result)==1 and result[0][0]==pos and TreeHash.leaf(result[0][1])==truth,'wrong latest original payload')
        else:require(not result,'false latest result')
    else:
        for p,raw in reversed(result):
            require(type(p)is int and lo<=p<hi and p<after and type(raw)is bytes,'wrong original event order')
            h=event(key,p,TreeHash.leaf(raw),h);after=p
        require(h==head,'conditional result omitted a key or returned the wrong original bytes')
    return tuple((p,raw) for p,raw in result),exit_state


def verify_sequence(headers,initial,key,lo,hi,latest,evidence):
    require(headers and len(headers)==len(evidence) and headers[0][2]<=lo<=hi<=headers[-1][3],'invalid conditional block chain')
    state=initial;result=[];policy=headers[0][1];position=headers[0][2];origin=headers[0][4]
    for header,packet in zip(headers,evidence,strict=True):
        require(header[1]==policy and (header[2],header[4])==(position,origin),'reordered blocks or raw splice')
        n,m=header[2:4];a=max(n,min(lo,m));b=max(n,min(hi,m));values,state=verify(header,state,key,a,b,latest,packet)
        result.extend(values);position=m;origin=header[5]
    return tuple(result[-1:] if latest else result),state


def encode_recipe(recipe):return caps.encode(recipe.canonical())


def open_recipe(header,wire):
    require(type(wire)is bytes and sha256(b'CFrecipe'+wire).digest()==header[6],'different certified immutable conditional recipe')
    policy,start,end,old,new,entries,nodes,ends=caps.decode(wire)
    require([policy,start,end,old,new]==header[1:6] and len(entries)==header[7] and
            entries==sorted(set(entries)) and all(type(s)is bytes for s in entries),'different licensed boundaries or entry states')
    groups=[];used=set()
    for i,(children,rows) in enumerate(nodes):
        require(i<len(entries) and not children or i>=len(entries) and len(children)>=2 and len(set(children))==len(children)
                and all(type(u)is int and 0<=u<i and u not in used for u in children),'noncanonical merge graph')
        used.update(children);previous=start-1
        for pos,h,labels in rows:
            require(type(pos)is int and previous<pos<end and type(h)is bytes and len(h)==32 and labels==sorted(set(labels))
                    and labels and all(map(valid_key,labels)),'bad shared original event');previous=pos
        groups.append(Group(tuple(children),list(rows),i if not children else min(groups[u].minimum for u in children)))
    sinks=dict(ends);require(len(sinks)==len(ends) and all(type(k)is bytes for k in sinks) and
                             len(set(sinks.values()))==len(sinks) and set(sinks.values())==set(range(len(groups)))-used,'wrong terminal states')
    result=Recipe(policy,start,end,old,new,tuple(entries),groups,sinks)
    require(encode_recipe(result)==wire,'noncanonical encoded recipe');return result


def join_licensed(left_header,left_wire,right_header,right_wire):
    """The two headers must have already been accepted against the original policy and raw authority."""
    return Archive(compose(open_recipe(left_header,left_wire),open_recipe(right_header,right_wire)))


def prove_sequence(blocks,initial,key,lo,hi,latest,body):
    require(blocks and blocks[0].start<=lo<=hi<=blocks[-1].end,'uncovered original window')
    completed=[];state=initial;winner=-1
    for i,archive in enumerate(blocks):
        j=bisect_left(archive.entries,state);require(j<len(archive.entries) and archive.entries[j]==state,'unlicensed actual block entry')
        a=max(archive.start,min(lo,archive.end));b=max(archive.start,min(hi,archive.end));rank=archive.context.rows[j][1];selected=False
        if latest and a<b and key in archive.seeds:
            spans=archive.seeds[key];_,first,_=spans[bisect_right(spans,rank,key=lambda v:v[0])-1]
            found=archive.predecessor(first,b);selected=found>=0 and archive.events[found][3]>=a
        if selected:winner=i
        completed.append((archive,state,j,a,b));state=archive.context.rows[j][2]
    pieces=[]
    for i,(archive,state,j,a,b) in enumerate(completed):
        if a==b or latest and i<winner:pieces.append([0,archive.context.proof(j)])
        else:pieces.append([1,archive.proof(state,key,a,b,latest,body)])
    return [b'CFparts1',winner,pieces]


def verify_parts(headers,initial,key,lo,hi,latest,evidence):
    tag,winner,pieces=evidence
    require(tag==b'CFparts1' and headers and len(headers)==len(pieces) and headers[0][2]<=lo<=hi<=headers[-1][3]
            and type(latest)is bool and type(winner)is int and -1<=winner<len(headers) and (latest or winner==-1),'incorrect conditional block partition')
    state=initial;result=[];policy=headers[0][1];p=headers[0][2];raw=headers[0][4]
    for i,(h,(mode,proof)) in enumerate(zip(headers,pieces,strict=True)):
        require(h[0]==b'CFblock1' and (h[1],h[2],h[4])==(policy,p,raw),'unlinked immutable transition')
        a=max(h[2],min(lo,h[3]));b=max(h[2],min(hi,h[3]))
        if a==b or latest and i<winner:
            require(mode==0 and i!=winner,'a matching latest block must intersect the queried window')
            _,(entry,rank,exit_state)=open_row(b'CFstate1',h[7],h[8],proof);require(entry==state,'context proof for a different predecessor');state=exit_state
        else:
            require(mode==1,'missing a required complete original block window');out,state=verify(h,state,key,a,b,latest,proof)
            if latest:require((len(out)==1)==(i==winner),'a later occurrence was omitted')
            result.extend(out)
        p=h[3];raw=h[5]
    return tuple(result),state
