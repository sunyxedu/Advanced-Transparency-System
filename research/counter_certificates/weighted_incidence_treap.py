"""Adaptive weighted treap baseline with a native old-root-checked batched edit.

Priorities use the Seidel--Aragon minimum-of-draws version. Opaque unsearched
subtrees are attached to the same ordered gaps after a rank improvement.
"""

from collections import Counter
from dataclasses import dataclass
from hashlib import sha256

from external_prefix_caps import decode,encode
from grouped_incidence_query import posting_check,posting_proof
from incidence_directory import classify,key_id
from incidence_merkle import digest as post_digest, is_hash, opaque, post_parts, posting_transition,word
from packed_digit_runs import require


EMPTY=sha256(b'WTrEmpty1').digest()


def hashed(tag,*parts):
    return sha256(tag+b''.join(parts)).digest()


def prio(seed,name_id,f):
    return hashed(b'WTrDraw1',seed,name_id,word(f))


def value(f,n,post):
    return hashed(b'WTrPost1',word(f),word(n),post)


def payload(priority,row):
    return hashed(b'WTrRank1',priority,row)


def branch(name,body,left,right):
    return hashed(b'WTrNode1',key_id(name),body,left,right)


@dataclass(frozen=True,slots=True)
class Stub:
    root:bytes


@dataclass(frozen=True,slots=True)
class Row:
    name:bytes
    priority:bytes
    val:bytes
    body:bytes
    f:int=0
    n:int=0
    post:object=None
    winner:int=0


@dataclass(frozen=True,slots=True)
class Node:
    row:Row
    left:object
    right:object
    root:bytes


@dataclass(frozen=True,slots=True)
class Pin:
    seed:bytes
    through:int=0
    keys:int=0
    touches:int=0
    occurrences:int=0
    root:bytes=EMPTY

    def __post_init__(self):
        require(is_hash(self.seed) and is_hash(self.root) and all(type(v) is int and 0<=v<1<<64
                for v in (self.through,self.keys,self.touches,self.occurrences)) and
                self.keys<=self.touches<=self.occurrences and bool(self.keys)==(self.root!=EMPTY),
                'malformed historical weighted-treap pin')

    def seal(self):
        return hashed(b'WTrPin01',self.seed,word(self.through),word(self.keys),
                      word(self.touches),word(self.occurrences),self.root)


def root(node):
    return EMPTY if node is None else node.root


def make_row(name,priority,f,n,post,winner=0):
    v=value(f,n,post_digest(post))
    return Row(name,priority,v,payload(priority,v),f,n,post,winner)


def cartesian(rows,gaps):
    require(len(gaps)==len(rows)+1,'wrong number of external BST gaps')
    if not rows:
        return gaps[0]
    size=len(rows)
    left,right,stack=[-1]*size,[-1]*size,[]
    ranks=[(r.priority,r.name) for r in rows]
    for i in range(size):
        prior=-1
        while stack and ranks[stack[-1]]>ranks[i]:
            prior=stack.pop()
        left[i]=prior
        if stack:
            right[stack[-1]]=i
        stack.append(i)
    start=stack[0]
    visit,built=[start],{}
    while visit:
        task=visit.pop()
        if task<0:
            i=~task
            a=gaps[i] if left[i]<0 else built[left[i]]
            b=gaps[i+1] if right[i]<0 else built[right[i]]
            r=rows[i]
            built[i]=Node(r,a,b,branch(r.name,r.body,root(a),root(b)))
        else:
            visit.append(~task)
            if left[task]>=0:
                visit.append(left[task])
            if right[task]>=0:
                visit.append(right[task])
    return built[start]


def project(tree,names):
    pos=0
    records,gaps=[],[]
    stack=[(tree,None,False)]
    while stack:
        node,limit,emit=stack.pop()
        if emit:
            records.append(node.row)
            if pos<len(names) and names[pos]==node.row.name:
                pos+=1
        elif pos==len(names) or (limit is not None and names[pos]>=limit):
            gaps.append(node)
        elif node is None:
            while pos<len(names) and (limit is None or names[pos]<limit):
                pos+=1
            gaps.append(None)
        else:
            stack.append((node.right,limit,False))
            stack.append((node,limit,True))
            stack.append((node.left,node.row.name,False))
    require(pos==len(names) and len(gaps)==len(records)+1,'incomplete monotone search cut')
    return records,gaps


def encode_gaps(gaps):
    mask=bytearray((len(gaps)+7)//8)
    words=[]
    for i,node in enumerate(gaps):
        if node is not None:
            mask[i//8]|=1<<(i%8)
            words.append(root(node))
    return bytes(mask)+b''.join(words)


def decode_gaps(blob,n):
    w=(n+7)//8
    require(type(blob) is bytes and len(blob)>=w and not (len(blob)-w)%32
            and (not n%8 or not blob[w-1]>>(n%8)),'invalid opaque gap field')
    out=[]
    pos=w
    for i in range(n):
        if (blob[i//8]>>(i%8))&1:
            h=blob[pos:pos+32]
            require(is_hash(h) and h!=EMPTY,'invalid nonempty gap')
            out.append(Stub(h))
            pos+=32
        else:
            out.append(None)
    require(pos==len(blob),'unused opaque subtrees')
    return out


def epoch(pin,source,*,old=None,wire=None):
    make=wire is None
    require(is_hash(pin.seed),'wrong ranking seed')
    if not source:
        require(make or wire==b'','nonempty no-change edit')
        return pin,old,b'',Counter()
    groups=classify(source)
    names=[k for k,_,_ in groups]
    touched={k:i for i,k in enumerate(names)}
    require(all(values[0][0]>=pin.through for _,_,values in groups),'overlap with sealed raw source')
    encoded=[]
    if make:
        require(root(old)==pin.root,'wrong publisher state')
        prior,gaps=project(old,names)
        for r in prior:
            i=touched.get(r.name)
            if i is None:
                encoded.append([r.name,r.priority,r.val])
            else:
                parts=post_parts(r.post,r.n,len(groups[i][2]))
                encoded.append([i,r.priority,r.f,r.n,b''.join(post_digest(v) for v in parts)])
    else:
        tag,encoded,blob=decode(wire)
        require(tag in (b'WTrEdit1',b'WTrEdit2') and type(encoded) is list,'unrecognized weighted edit')
        gaps=decode_gaps(blob,len(encoded)+1)
        prior=[]
    after={}
    recorded=set()
    cost=Counter()
    for j,fields in enumerate(encoded):
        key,descriptor,*data=fields
        name_for_priority=names[key] if type(key) is int and 0<=key<len(names) else key
        if not make and tag==b'WTrEdit2':
            require(type(descriptor) is int and 1<=descriptor<=pin.touches and type(name_for_priority) is bytes,
                    'unrelated priority-draw ordinal')
            winner=descriptor
            priority=prio(pin.seed,key_id(name_for_priority),winner)
        else:
            winner=prior[j].winner if make else 0
            priority=descriptor
        require(is_hash(priority),'malformed old priority')
        if type(key) is int:
            require(0<=key<len(names) and len(data)==3 and key not in recorded,'malformed requested old row')
            f,n,blob=data
            name,k,changes=groups[key]
            require(type(f) is int and type(n) is int and 1<=f<=n<=pin.occurrences and type(blob) is bytes
                    and len(blob)%32==0,'malformed touched row')
            parts = post_parts(prior[j].post,n,len(changes)) if make else [opaque(blob[z:z+32]) for z in range(0,len(blob),32)]
            previous,post,joins=posting_transition(n,changes,parts)
            require(winner<=f,'old draw follows the claimed touch count')
            oldrow=make_row(name,priority,f,n,previous,winner)
            if make:
                require(oldrow.val==prior[j].val,'disagrees with existing posting')
            else:
                prior.append(oldrow)
            newscore=min(priority,prio(pin.seed,k,f+1))
            cost['priority_changes']+=int(newscore != priority)
            after[name]=make_row(name,newscore,f+1,n+len(changes),post,f+1 if newscore!=priority else winner)
            cost.update(post_joins=joins,post_words=len(parts),atoms=len(changes))
            recorded.add(key)
        else:
            require(type(key) is bytes and key not in touched and len(data)==1 and is_hash(data[0]),
                    'malformed unaffected record')
            if not make:
                key_id(key)
                prior.append(Row(key,priority,data[0],payload(priority,data[0]),winner=winner))
    require(all(a.name<b.name for a,b in zip(prior,prior[1:])),'old visible pivots not ordered')
    if not make:
        require(root(cartesian(prior,gaps))==pin.root,'old search cut disagrees with the held root')
    pos=0
    rows,new_gaps=[],[]
    for j in range(len(gaps)):
        limit=prior[j].name if j<len(prior) else None
        while pos<len(groups) and (limit is None or names[pos]<limit):
            require(gaps[j] is None and pos not in recorded,'new key placed behind an opaque old search subtree')
            name,k,changes=groups[pos]
            _,p,joins=posting_transition(0,changes,[])
            new_gaps.append(None)
            rows.append(make_row(name,prio(pin.seed,k,1),1,len(changes),p,1))
            cost.update(births=1,atoms=len(changes),post_joins=joins)
            pos+=1
        new_gaps.append(gaps[j])
        if limit is not None:
            if pos<len(names) and names[pos]==limit:
                require(pos in recorded,'hidden old touched key')
                rows.append(after[limit])
                pos+=1
            else:
                rows.append(prior[j])
    require(pos==len(groups),'omitted touched key')
    new=cartesian(rows,new_gaps)
    until=max(c[-1][0]+1 for _,_,c in groups)
    result=Pin(pin.seed,until,pin.keys+cost['births'],pin.touches+len(groups),pin.occurrences+cost['atoms'],root(new))
    cost.update(open_old=len(prior),rebuild=len(rows),retained_nonempty_gaps=sum(g is not None for g in gaps))
    if make:
        wire=encode([b'WTrEdit1',encoded,encode_gaps(gaps)])
    return result,new,wire,cost


def compact_edit(pin,tree,source,wire):
    if not wire:return wire
    tag,records,gaps=decode(wire)
    require(tag==b'WTrEdit1','expected complete original priority words')
    rows,_=project(tree,[k for k,_ in source])
    for fields,row in zip(records,rows,strict=True):
        require(row.winner>=1 and prio(pin.seed,key_id(row.name),row.winner)==fields[1],'wrong stored draw ordinal')
        fields[1]=row.winner
    return encode([b'WTrEdit2',records,gaps])


def serve(pin,tree,positions,raw_date,key,lo,hi,*,latest=False,compact=False):
    require(pin.through<=raw_date and 0<=lo<=hi<=raw_date,'outside original date')
    if lo==hi:
        return b'',[]
    path=[]
    node=tree
    while node is not None:
        r=node.row
        if r.name==key:
            post,ps=posting_proof(r,positions[key],lo,hi,latest)
            return encode([path,[r.f,r.n,r.winner if compact else r.priority,root(node.left),root(node.right),post]]),ps
        left=key<r.name
        path.append([r.name,r.body,root(node.right if left else node.left)])
        node=node.left if left else node.right
    return encode([path,None]),[]


def read(pin,raw_date,key,lo,hi,wire,records,*,latest=False):
    key_id(key)
    require(type(raw_date) is int and pin.through<=raw_date and 0<=lo<=hi<=raw_date and type(latest) is bool,
            'invalid old source date')
    if lo==hi:
        require(not wire and not records,'unexpected empty-interval evidence')
        return []
    path,terminal=decode(wire)
    if terminal is None:
        require(not records,'nonempty absent-key response')
        h,ps=EMPTY,[]
    else:
        f,n,score,l,r,post=terminal
        if type(score) is int:
            require(type(f) is int and 1<=score<=f,'wrong claimed priority draw')
            score=prio(pin.seed,key_id(key),score)
        require(type(f) is int and type(n) is int and 0<f<=n<=pin.occurrences
                and all(is_hash(x) for x in (score,l,r)),'malformed target record')
        ph,ps=posting_check(n,pin.through,lo,hi,latest,post,records)
        h=branch(key,payload(score,value(f,n,ph)),l,r)
    for name,body,other in reversed(path):
        require(type(name) is bytes and name!=key and is_hash(body) and is_hash(other),'inconsistent old search path')
        h=branch(name,body,h,other) if key<name else branch(name,body,other,h)
    require(h==pin.root,'incorrect authenticated historical root')
    return ps


def checkpoint(pin,raw_date,raw_root,policy):
    require(type(raw_date) is int and pin.through<=raw_date<1<<64 and is_hash(raw_root) and is_hash(policy),
            'invalid original checkpoint attachment')
    return hashed(b'WTrHist1',word(raw_date),raw_root,policy,pin.seal())


def read_attached(accepted,pin,raw_date,raw_root,policy,key,lo,hi,wire,records,*,latest=False):
    require(accepted==checkpoint(pin,raw_date,raw_root,policy),'wrong old original release or map')
    return read(pin,raw_date,key,lo,hi,wire,records,latest=latest)
