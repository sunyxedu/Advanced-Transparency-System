"""Original source binding and an independent full-history reference for backward radix receipts."""

from bisect import bisect_left
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from build_backward_radix_source import AREA,GUEST
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from fork_checkpoint import EMPTY_CHAIN, source_journal
from frequency_bank_source import prepare as original_input
from monotone_graph import Reader
from packed_digit_runs import require
from rank_page_cover import Directory


HOST=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host').resolve()
IMAGE=AREA/'approved'/(GUEST+'.id')
PROGRAM=AREA/'approved'/(GUEST+'.bin')


def hashed(tag,*pieces):
    return sha256(tag+b''.join(pieces)).digest()


NIL=hashed(b'RdNil001')


def field(name):
    return bytes.fromhex('ffffffff') if name is None else pack('>I',len(name))+name


def ordered(nodes,tag):
    if len(nodes)==1:
        return nodes[0]
    width=1 << ((len(nodes)-1).bit_length()-1)
    return hashed(tag,ordered(nodes[:width],tag),ordered(nodes[width:],tag))


@dataclass(frozen=True)
class Cut:
    index:int
    end:int
    seq:int
    slots:int
    raw:bytes
    chain:bytes
    last:bytes

    def encoded(self):
        return pack('>IQQQ',self.index,self.end,self.seq,self.slots)+self.raw+self.chain+self.last

    def leaf(self):
        return hashed(b'RdCut001',self.encoded())


class IssueHash:
    @staticmethod
    def join(left,right):
        return hashed(b'RdHis001',left,right)
    empty=hashed(b'RdEmp001')


def verify_cut(journal,cut,path):
    r=Reader(journal)
    require(r.take(8)==b'RdSrc001','unapproved backward source ABI')
    r.take(96); count=r.number(4); end=r.number(8); raw=r.take(32);chain=r.take(32)
    seq=r.number(8);slots=r.number(8);last=r.take(32);root=r.take(32);r.done()
    require(type(cut) is Cut and type(cut.index) is int and 0<=cut.index<=count and cut.end<=end
            and 1<=cut.slots<=slots and 1<=cut.seq<=seq and all(type(x) is bytes and len(x)==32 for x in
                  (cut.raw,cut.chain,cut.last)), 'invalid selected old backward cut')
    if cut.index==count:
        require(not path and (cut.end,cut.seq,cut.slots,cut.raw,cut.chain,cut.last)==(end,seq,slots,raw,chain,last),
                'wrong terminal original or backward cut')
    else:
        from ct_cold_disclosure import visit
        hashes=iter(path)
        def outside(_start,_size):
            side=next(hashes,None)
            require(type(side) is bytes and len(side)==32,'missing native issue side')
            return side
        actual=visit(count+1,[(cut.index,cut.index+1)],outside,lambda _:cut.leaf(),IssueHash.join)
        require(actual==root and next(hashes,None) is None,'incorrect original issuance membership')
    return cut


def bind(journal,trust,signature,notes,*,compact=False):
    r=Reader(journal)
    require(r.take(8)==b'RdSrc001' and trust.parts[2]==2 and trust.rules().initial_vm==EMPTY_CHAIN and
            r.take(32)==trust.raw_image and r.take(32)==trust.policy,'wrong approved original issuer or policy')
    parent=r.take(32); epochs=r.number(4);n=r.number(8);raw=r.take(32);chain=r.take(32)
    seq=r.number(8);slots=r.number(8);r.take(64);r.done()
    require(0<epochs<trust.rules().stride and 1<=slots<=seq and
            parent==sha256(source_journal(trust.policy,n,epochs,chain)).digest(),'wrong original CARRY parent journal')
    if compact:
        from shared_window_genesis_head import read_digest
        external,_=read_digest(trust.origin,n,raw,signature,notes)
    else:
        external,_=signed_link(trust.origin,signature,SimpleNamespace(size=n,raw=raw),notes)
    return external


class SlowDirectory:
    """Read immutable prior rows to determine a table independently of the guest's mutable latest cells."""
    def __init__(self, observe=None):
        self.observe=observe
        self.raw_slots=[(None,None)]
        self.slot_ids={}
        self.sorted=[]
        self.posts=[Directory(TreeHash,True)]
        self.rows=[]
        self.slots=0
        self.write(0)

    def write(self,slot):
        self.slots=max(self.slots,slot+1)
        name,following=self.raw_slots[slot]
        posts=self.posts[slot]
        body=hashed(b'RdPay001',field(name),field(following),pack('>Q',posts.count),posts.root())
        low=0;columns=[]
        while low<max(1,(self.slots-1).bit_length()):
            width=(low+1).bit_length()
            table=[NIL]*(1<<width)
            # Chronology determines all prior child labels, including newly introduced high levels.
            for prior_slot,prior in self.rows:
                if prior_slot>>(low+width)==slot>>(low+width):
                    table[(prior_slot>>low)&((1<<width)-1)]=prior
            table[(slot>>low)&((1<<width)-1)]=NIL
            columns.append(ordered(table,b'RdTab001'))
            low+=width
        last=hashed(b'RdRow001',pack('>QQQ',len(self.rows)+1,slot,self.slots),body,ordered(columns,b'RdCol001'))
        self.rows.append((slot,last))
        if self.observe is not None:
            self.observe(slot,(name,following,posts.count,posts.root()),body,last)

    def append(self,groups):
        dirty=set()
        for k,ps in sorted(groups.items()):
            if k not in self.slot_ids:
                at=bisect_left(self.sorted,k)
                pred=self.slot_ids[self.sorted[at-1]] if at else 0
                a,b=self.raw_slots[pred]
                self.raw_slots[pred]=(a,k)
                self.sorted.insert(at,k);self.slot_ids[k]=len(self.raw_slots)
                self.raw_slots.append((k,b));self.posts.append(Directory(TreeHash,True))
                dirty.add(pred)
            slot=self.slot_ids[k]
            dirty.add(slot)
            for p in ps:
                self.posts[slot].append_leaf(TreeHash.leaf(pack('>Q',p)))
        for slot in sorted(dirty):
            self.write(slot)

    def cut(self,i,end,raw,chain):
        return Cut(i,end,len(self.rows),self.slots,raw,chain,self.rows[-1][1])


def cut_path(history,idx):
    if idx==history.count-1:
        return ()
    from ct_cold_disclosure import visit
    sides=[];cut=history.at(history.count)
    def outside(a,n):
        x=cut.subroot(a,n);sides.append(x);return x
    actual=visit(history.count,[(idx,idx+1)],outside,lambda p:cut.subroot(p,1),IssueHash.join)
    require(actual==cut.root,'bad independent issuance history')
    return tuple(sides)


def prepare(case,n,*,observe=None):
    original=original_input(case,n)
    expected=original.expected
    r=Reader(expected);require(r.take(8)==b'FQsrc001','wrong checked original fixture')
    image=r.take(32);policy=r.take(32);parent=r.take(32);epochs=r.number(4)
    require(image==original.original.trust.raw_image and policy==original.original.trust.policy and
            parent==sha256(original.original.prior).digest() and epochs==len(original.dates),'unbound source input preparation')
    directory=SlowDirectory(observe)
    cuts=[directory.cut(0,0,TreeHash.empty,EMPTY_CHAIN)]
    history=Directory(IssueHash,True)
    history.append_leaf(cuts[0].leaf())
    base=0
    for i,stop in enumerate(original.dates,1):
        require(stop==r.number(8),'different original release')
        raw,chain=r.take(32),r.take(32);r.take(96)
        groups={}
        for name,ps in original.original.names.items():
            active=ps[bisect_left(ps,base):bisect_left(ps,stop)]
            if active:
                groups[name]=active
        directory.append(groups)
        current=directory.cut(i,stop,raw,chain);cuts.append(current);history.append_leaf(current.leaf())
        base=stop
    r.done()
    terminal=cuts[-1]
    journal=(b'RdSrc001'+image+policy+parent+pack('>IQ',epochs,terminal.end)+terminal.raw+terminal.chain+
             pack('>QQ',terminal.seq,terminal.slots)+terminal.last+history.root())
    require(len(journal)==260,'invalid expected backward journal encoding')
    job=b'RdInput1'+original.job[8:]
    return SimpleNamespace(original=original.original,records=original.records,dates=original.dates,oracle=directory,
                           cuts=cuts,history=history,job=job,expected=journal,slots=original.slots)


def stock_journal(path):
    return verified_journal(HOST,IMAGE.read_text().strip(),path)
