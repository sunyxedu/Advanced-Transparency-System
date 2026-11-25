"""Independent original-carried batch-spine compilation, finite old-head clock and signed-reader checks."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from backward_radix_source import HOST,field,hashed
from build_batch_spine_source import AREA,GUEST
from ct_cold_disclosure import TreeHash,visit
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from fork_checkpoint import EMPTY_CHAIN,source_journal
from frequency_bank_source import prepare as original_input
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory,split_size


IMAGE=AREA/'approved'/(GUEST+'.id')
PROGRAM=AREA/'approved'/(GUEST+'.bin')
NIL=hashed(b'SpNil001')
SENTINEL=hashed(b'RdPay001',field(None),field(None),pack('>Q',0),TreeHash.empty)


def shape(slots):
    top=max(1,(slots-1).bit_length());bits=[];z=0
    while z<top:
        b=(z+1).bit_length();bits.append((z,b));z+=b
    return bits


def ordered(nodes,tag):
    if len(nodes)==1:return nodes[0]
    k=split_size(len(nodes))
    return hashed(tag,ordered(nodes[:k],tag),ordered(nodes[k:],tag))


def colroot(values):
    start=0;parts=[]
    while start<len(values):
        end=min(len(values),start+max(1,start));parts.append(ordered(values[start:end],b'SpCol001'));start=end
    root=parts.pop()
    for p in reversed(parts):root=hashed(b'SpCol001',p,root)
    return root


class SlowHistory:
    """Resolve every old cell by walking prior installs; newly produced cells become visible at frame end."""
    def __init__(self):
        self.events=[]
        self.slots=0;self.token=NIL
        self.publish(0,[(0,SENTINEL)])

    def publish(self,epoch,updates):
        if not updates:return
        assert updates==sorted(updates) and len(set(s for s,_ in updates))==len(updates)
        oldshape=shape(self.slots) if self.slots else []
        next_slots=max(self.slots,updates[-1][0]+1)
        groups=shape(next_slots)
        pending=[]
        if self.slots:
            for z,b in groups[len(oldshape):]:self.events.append((z,0,0,self.token))
        def table(z,b,slot):
            parent=slot>>(z+b);values=[NIL]*(1<<b);found=set()
            for height,p,d,v in reversed(self.events):
                if z==height and p==parent and d not in found:
                    values[d]=v;found.add(d)
                    if len(found)==len(values):break
            return parent,values
        def descend(data,d):
            sample,body=data[0]
            if not d:
                assert len(data)==1
                return hashed(b'SpLeaf01',pack('>QQ',epoch,sample),body)
            z,b=groups[d-1];top=z+b
            partitions=defaultdict(list)
            for s,h in data:partitions[(s>>z)% (1<<b)].append((s,h))
            if len(partitions)>1:
                prefix,values=table(z,b,sample)
                for digit,part in partitions.items():
                    v=descend(part,d-1)
                    pending.append((z,prefix,digit,v));values[digit]=v
                return hashed(b'SpFork01',pack('>QQQ',epoch,top,prefix),ordered(values,b'SpTab001'))
            masked=[];trail=[];bottom=top
            while d:
                z,b=groups[d-1]
                if sample>>z!=data[-1][0]>>z:break
                p,values=table(z,b,sample);digit=(sample>>z)% (1<<b)
                values[digit]=NIL
                masked.append(ordered(values,b'SpTab001'));trail.append((z,p,digit))
                bottom=z;d-=1
            child=descend(data,d)
            token=hashed(b'SpPath01',pack('>QQQQ',epoch,top,bottom,sample),child,colroot(masked[::-1]))
            pending.extend((z,p,digit,child if z==bottom else token) for z,p,digit in trail)
            return token
        root=descend(updates,len(groups))
        require(len({(z,p,d) for z,p,d,v in pending})==len(pending),'two updates to the same coordinate inside a batch')
        self.events.extend(pending);self.slots=next_slots;self.token=root


@dataclass(frozen=True)
class Cut:
    epoch:int
    end:int
    slots:int
    profile:int
    raw:bytes
    chain:bytes
    token:bytes

    def head(self):
        return [self.epoch,self.slots,self.profile,self.token]

    def root(self):
        return hashed(b'SpHead01',pack('>QQQ',self.epoch,self.slots,self.profile),self.token)

    def leaf(self):
        return hashed(b'SpCut001',pack('>QQQQ',self.epoch,self.end,self.slots,self.profile),self.raw,self.chain,self.token)


class IssueHash:
    empty=hashed(b'SpEmp001')
    @staticmethod
    def join(l,r):return hashed(b'SpIss001',l,r)


def parse_journal(data):
    r=Reader(data)
    require(r.take(8)==b'SpSrc001','wrong causal batch spine journal')
    image,policy,parent=r.take(32),r.take(32),r.take(32)
    epoch,end=r.number(8),r.number(8);raw,chain=r.take(32),r.take(32)
    slots,profile=r.number(8),r.number(8);token,history=r.take(32),r.take(32);r.done()
    require(0<epoch<1<<32 and 0<end and slots>0 and profile==1,'unsupported original batch spine terminal')
    return image,policy,parent,Cut(epoch,end,slots,profile,raw,chain,token),history


def bind(journal,trust,signature,notes,*,compact=False):
    image,policy,parent,head,_=parse_journal(journal)
    require(trust.parts[2]==2 and trust.rules().initial_vm==EMPTY_CHAIN and image==trust.raw_image and
            policy==trust.policy and head.epoch<trust.rules().stride and
            parent==sha256(source_journal(policy,head.end,head.epoch,head.chain)).digest(),'unrecognized original CARRY/policy/cut')
    if compact:
        from shared_window_genesis_head import read_digest
        return read_digest(trust.origin,head.end,head.raw,signature,notes)[0]
    return signed_link(trust.origin,signature,SimpleNamespace(size=head.end,raw=head.raw),notes)[0]


def opening(tree,epoch):
    if epoch==tree.count-1:return b''
    cut=tree.at(tree.count);hidden=[]
    def opaque(a,n):
        v=cut.subroot(a,n);hidden.append(v);return v
    result=visit(tree.count,[(epoch,epoch+1)],opaque,lambda i:cut.subroot(i,1),IssueHash.join)
    require(result==tree.root(),'incorrect historical head tree')
    return b''.join(hidden)


def verify_cut(journal,cut,proof):
    *_,terminal,root=parse_journal(journal)
    require(0<=cut.epoch<=terminal.epoch and 0<=cut.end<=terminal.end and 0<cut.slots<=terminal.slots and cut.profile==1 and
            all(type(h) is bytes and len(h)==32 for h in (cut.raw,cut.chain,cut.token)) and type(proof) is bytes and len(proof)%32==0,
            'bad selected batch spine issue')
    if cut.epoch==terminal.epoch:
        require(not proof and cut==terminal,'different terminal backward source');return
    hs=iter(proof[i:i+32] for i in range(0,len(proof),32))
    def opaque(a,n):
        value=next(hs,None);require(value is not None,'missing actual issue sibling');return value
    value=visit(terminal.epoch+1,[(cut.epoch,cut.epoch+1)],opaque,lambda i:cut.leaf(),IssueHash.join)
    require(value==root and next(hs,None) is None,'incorrect old source issue')


def prepare(case,n):
    fixture=original_input(case,n);orig=fixture.original
    r=Reader(fixture.expected);require(r.take(8)==b'FQsrc001','unknown original input fixture')
    image,policy,parent=r.take(32),r.take(32),r.take(32);epochs=r.number(4)
    require(image==orig.trust.raw_image and policy==orig.trust.policy and parent==sha256(orig.prior).digest() and epochs==len(fixture.dates),
            'unrelated original source registration')
    posts={}
    for k,ps in orig.names.items():
        tree=Directory(TreeHash,True)
        for index in ps:tree.append_leaf(TreeHash.leaf(pack('>Q',index)))
        posts[k]=tree
    state=SlowHistory()
    cuts=[Cut(0,0,state.slots,1,TreeHash.empty,EMPTY_CHAIN,state.token)]
    history=Directory(IssueHash,True);history.append_leaf(cuts[0].leaf())
    before={0:SENTINEL};ids={None:0};prior=0;batches=[]
    for epoch,end in enumerate(fixture.dates,1):
        require(end==r.number(8),'bad actual source issuance')
        raw,chain=r.take(32),r.take(32);r.take(96)
        counts={k:bisect_left(ps,end) for k,ps in orig.names.items()}
        live=sorted(k for k,c in counts.items() if c)
        new={k:ps[bisect_left(ps,prior):counts[k]] for k,ps in orig.names.items() if bisect_left(ps,prior)<counts[k]}
        for k in live:
            if k not in ids:ids[k]=len(ids)
        fields={};order=[None,*live]
        for i,k in enumerate(order):
            nxt=order[i+1] if i+1<len(order) else None
            count=0 if k is None else counts[k];post=TreeHash.empty if k is None else posts[k].at(count).root
            fields[ids[k]]=hashed(b'RdPay001',field(k),field(nxt),pack('>Q',count),post)
        dirty=sorted((slot,val) for slot,val in fields.items() if before.get(slot)!=val)
        state.publish(epoch,dirty)
        cut=Cut(epoch,end,state.slots,1,raw,chain,state.token);cuts.append(cut);history.append_leaf(cut.leaf())
        before=fields;prior=end;batches.append(new)
    r.done();last=cuts[-1]
    expected=b'SpSrc001'+image+policy+parent+pack('>QQ',epochs,last.end)+last.raw+last.chain+pack('>QQ',last.slots,1)+last.token+history.root()
    require(len(expected)==264 and cuts[0].root().hex()=='07fbc2e106330761c77d0d177492a7c516ccc7bc8ddd3b2de651dc039b6e31cf',
            'changed registered genesis')
    return SimpleNamespace(original=orig,records=fixture.records,dates=fixture.dates,batches=batches,cuts=cuts,history=history,
                           job=b'SpInput1'+fixture.job[8:],expected=expected,slots=fixture.slots)


def stock_journal(receipt):return verified_journal(HOST,IMAGE.read_text().strip(),receipt)
