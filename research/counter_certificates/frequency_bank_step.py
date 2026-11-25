"""Source and detached receiver for a constant-journal, sparsely opened frequency continuation."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_frequency_bank_step import AREA,ID
from check_causal_cochange_origin import public
from check_ordered_catalog_source import HOST,field
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
import frequency_bank_source as full
from fork_checkpoint import EMPTY_CHAIN
from incidence_directory import GENESIS,Pin,Publisher
from incidence_query import read
from monotone_graph import Reader
from ordered_catalog_receipt import _decode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_inclusion
from rfc_source_batch import aligned_widths
import shared_window_genesis_head as signed_head
from vindex_history import verify_raw_records


U32=lambda n:pack('>I',n)
U64=lambda n:pack('>Q',n)


@dataclass(frozen=True)
class View:
    size:int
    raw:bytes
    chain:bytes
    pin:Pin

    @classmethod
    def read(cls,r):
        n,raw,chain=r.number(8),r.take(32),r.take(32)
        pin=Pin(*(r.number(8) for _ in range(4)),r.take(32),r.take(32))
        require(n>0 and pin.through<=n,'unrelated historical native and raw extents')
        return cls(n,raw,chain,pin)

    def wire(self):
        return U64(self.size)+self.raw+self.chain+pack('>QQQQ',*self.pin.fields()[:4])+self.pin.births+self.pin.banks

    def atom(self,e):
        return TreeHash.leaf(b'FQentry1'+U32(e)+self.wire())


def peaks(tree,n):
    out=[]
    start=0
    for w in aligned_widths(0,n):
        out.append(tree.at(n).subroot(start,w));start+=w
    return b''.join(out)


def capture(case='sabre',end=464):
    # This golden fixture independently recreates every held pin and reusable
    # native cut once. A continuation below consumes only the requested slices.
    expected=full.prepare(case,end)
    old=Reader(expected.expected)
    require(old.take(8)==b'FQsrc001','wrong comparison image')
    old.take(96);count=old.number(4)
    views=[View.read(old) for _ in range(count)];old.done()
    raw=Directory(TreeHash,True);history=Directory(TreeHash,True)
    bodies=expected.records
    hashed=[TreeHash.leaf(b) for b in bodies]
    labels=defaultdict(list)
    for k,ps in expected.original.names.items():
        for p in ps: labels[p].append(k)
    for v in hashed: raw.append_leaf(v)
    owner=Publisher('frequency')
    frames=[];previous=0
    for index,(t,v) in enumerate(zip(expected.dates,views,strict=True)):
        by_key=defaultdict(list)
        for p in range(previous,t):
            for k in labels[p]:by_key[k].append((p,hashed[p]))
        groups=sorted(by_key.items())
        snap,update,stats=owner.append(groups)
        require(snap.pin==v.pin and raw.at(t).root==v.raw,'wrong golden native or raw root')
        history.append_leaf(v.atom(index+1))
        frames.append((groups,update,stats))
        previous=t
    return SimpleNamespace(case=case,reference=expected,views=views,raw=raw,history=history,frames=frames,owner=owner)


def encode_frame(old,end,groups,update,raw):
    actions=[];oldcuts=[];names={k for k,_ in groups}
    if groups:
        tag,actions,birth,below,levels,banks=decode(update)
        require(tag==b'IncUpd01' and len(actions)==len(groups),'wrong issued sparse transition')
        if birth:
            root,_=_decode([old.pin.births],birth)[0]
            stack=[(root,False)]
            while stack:
                v,done=stack.pop()
                if done:
                    oldcuts.append(None)
                elif v.left is None:
                    require(v.head.lo[1]==v.head.hi[1]==0,'nonbirth old extent')
                    names.update((v.head.lo[0],v.head.hi[0]));oldcuts.append(v.head)
                else:stack.extend(((v,True),(v.right,False),(v.left,False)))
    else:require(not update,'unexpected unchanged transition')
    names=sorted(names)
    index={k:i for i,k in enumerate(names)}
    data=bytearray(U32(end-old.size))
    at={};start=old.size
    for w in aligned_widths(start,end):
        at.setdefault('raw_tile',len(data));data.extend(raw.at(end).subroot(start,w));start+=w
    data.extend(U32(len(names)))
    for k in names:
        at.setdefault('dictionary',len(data)+4);data.extend(field(k))
    active={}
    for _,values in groups:
        for p,h in values:require(active.setdefault(p,h)==h,'inconsistent raw atom')
    positions=sorted(active);loc={p:i for i,p in enumerate(positions)}
    data.extend(U32(len(positions)))
    for p in positions:
        data.extend(U32(p-old.size));at.setdefault('mapped_raw',len(data));data.extend(active[p])
    data.extend(U32(len(groups)))
    for (k,values),action in zip(groups,actions,strict=True):
        data.extend(pack('>II',index[k],len(values)))
        for p,_ in values:data.extend(U32(loc[p]))
        if action is None:data.append(0)
        else:
            slot,g,n,parts=action
            mark='existing_begin' not in at
            if mark:at['existing_begin']=len(data)
            data.append(1);at.setdefault('old_slot',len(data)+7);data.extend(pack('>QQQ',slot,g,n))
            if parts:at.setdefault('old_posting',len(data))
            data.extend(parts)
            if mark:at['existing_end']=len(data)
    if oldcuts:
        data.extend(U32(sum(v is not None for v in oldcuts)))
        for v in oldcuts:
            if v is None:data.append(1);continue
            data.append(0);data.extend(pack('>QII',v.n,v.height,index[v.lo[0]]))
            if v.n>1:data.extend(U32(index[v.hi[0]]))
            at.setdefault('old_birth',len(data));data.extend(v.body)
    if groups:
        at['bank_prefix']=len(data);data.extend(below)
        for row in levels:
            data.extend(U64(row[0] if row else 0))
            if row:at.setdefault('bank_root',len(data));data.extend(row[1])
        for donors,sides in banks:
            data.extend(U32(len(donors)))
            for k,g,n,post in donors:
                at.setdefault('donor_key',len(data));data.extend(k+pack('>QQ',g,n)+post)
            data.extend(U32(len(sides)//32))
            if sides:at.setdefault('bank_frontier',len(data))
            data.extend(sides)
    return bytes(data),at,dict(distinct_names=len(names),new_groups=len(groups),new_postings=sum(len(v) for _,v in groups),
                                raw_tiles=len(aligned_widths(old.size,end)),mapped_rows=len(positions),
                                old_birth_pieces=sum(v is not None for v in oldcuts),
                                old_posting_hashes=sum(len(a[3])//32 for a in actions if a is not None),
                                donated_rows=sum(len(d) for d,_ in banks) if groups else 0,
                                bank_side_hashes=sum(len(x)//32 for _,x in banks) if groups else 0)


def original_receipt(case,e):
    require(case=='sabre' and 1<=e<=4,'this fixture requires an actual registered original cutoff receipt')
    return Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(e)/'source.receipt'


def full_baseline(trace,stop):
    parent=original_receipt(trace.case,stop)
    trust=trace.reference.original.trust
    journal=verified_journal(HOST,trust.raw_image.hex(),parent)
    names=sorted({k for groups,_,_ in trace.frames[:stop] for k,_ in groups})
    ids={k:i for i,k in enumerate(names)}
    data=bytearray(b'FQinput1'+trust.raw_image+field(journal)+U32(len(names)))
    for k in names:data.extend(field(k))
    old=0
    for view,(groups,_,_) in zip(trace.views[:stop],trace.frames[:stop],strict=True):
        data.extend(U32(view.size-old))
        p=old
        for w in aligned_widths(old,view.size):
            data.extend(trace.raw.at(view.size).subroot(p,w));p+=w
        values={p:d for _,rows in groups for p,d in rows}
        ps=sorted(values);idx={p:i for i,p in enumerate(ps)}
        data.extend(U32(len(ps)))
        for p in ps:data.extend(U32(p-old)+values[p])
        data.extend(U32(len(groups)))
        for k,rows in groups:
            data.extend(pack('>II',ids[k],len(rows)))
            for p,_ in rows:data.extend(U32(idx[p]))
        old=view.size
    expected=b'FQsrc001'+trust.raw_image+trust.policy+sha256(journal).digest()+U32(stop)+b''.join(v.wire() for v in trace.views[:stop])
    return bytes(data),expected,parent


def build(trace,start,stop,prior_file,*,migration=False):
    require(1<=start<stop<=len(trace.views),'invalid nonempty protected suffix')
    v=trace.reference;trust=v.original.trust
    step=bytes.fromhex(ID.read_text().strip());seed=bytes.fromhex(full.IMAGE.read_text().strip())
    prior=verified_journal(HOST,(seed if migration else step).hex(),prior_file)
    actual=original_receipt(trace.case,stop)
    authority=verified_journal(HOST,trust.raw_image.hex(),actual)
    end=trace.views[stop-1]
    require(authority==b'CPCARRY1'+trust.policy+U64(end.size)+U32(stop)+end.chain,'different final original CARRY')
    first=trace.views[start-1]
    old=Reader(prior)
    if migration:
        require(old.take(8)==b'FQsrc001' and old.take(64)==trust.raw_image+trust.policy,'wrong FQ seed')
        old.take(32);require(old.number(4)==start,'wrong migration date')
        require([View.read(old) for _ in range(start)]==trace.views[:start],'different genuine migration prefix')
    else:
        require(old.take(8)==b'FQstep01' and old.take(128)==step+seed+trust.raw_image+trust.policy and
                old.number(4)==start and View.read(old)==first and old.take(32)==trace.history.at(start).root,
                'wrong prior sparse certificate')
    old.done()
    data=bytearray(b'FQstepin'+step+seed+trust.raw_image+bytes([int(not migration)])+field(prior)+field(authority))
    offsets={'self_id':8,'seed_id':40,'original_id':72,'prior_journal':109,'current_source':109+len(prior)+4}
    if not migration:
        offsets['old_history_peaks']=len(data);data.extend(peaks(trace.history,start))
    offsets['old_raw_peaks']=len(data);data.extend(peaks(trace.raw,first.size))
    frames=[]
    for i in range(start,stop):
        groups,proof,_=trace.frames[i]
        frame,at,stats=encode_frame(trace.views[i-1],trace.views[i].size,groups,proof,trace.raw)
        for name,size in at.items():offsets.setdefault(name,len(data)+size)
        data.extend(frame);frames.append(dict(encoded_bytes=len(frame),**stats))
    expected=b'FQstep01'+step+seed+trust.raw_image+trust.policy+U32(stop)+end.wire()+trace.history.at(stop).root
    return SimpleNamespace(data=bytes(data),expected=expected,old=prior_file,source=actual,old_journal=prior,
                           authority=authority,offsets=offsets,frames=frames,raw_peaks=first.size.bit_count(),
                           history_peaks=0 if migration else start.bit_count())


def pin_journal(journal,trust):
    step=bytes.fromhex(ID.read_text().strip());seed=bytes.fromhex(full.IMAGE.read_text().strip())
    r=Reader(journal)
    require(r.take(8)==b'FQstep01' and r.take(128)==step+seed+trust.raw_image+trust.policy,
            'different recipient-pinned self image, seed image, original source or policy')
    e=r.number(4);view=View.read(r);hist=r.take(32);r.done()
    require(trust.parts[2]==2 and trust.rules().initial_vm==EMPTY_CHAIN and 0<e<trust.rules().stride,
            'different source issuance contract or genesis')
    return e,view,hist


def receive(case,questions,packet):
    tag,receipt,signature,openings=decode(packet)
    require(tag==b'FQsrvc01' and len(questions)==len(openings),'wrong sparse historical response')
    _,trust,_,_,notes=public(case)
    with TemporaryDirectory() as tmp:
        seal=Path(tmp)/'receipt';seal.write_bytes(receipt)
        journal=verified_journal(HOST,ID.read_text().strip(),seal)
    e,current,hist=pin_journal(journal,trust)
    signed,_=signed_head.read_digest(trust.origin,current.size,current.raw,signature,notes)
    result=[]
    for q,(entry,history,proof,bodies,sides) in zip(questions,openings,strict=True):
        i,n,raw,k,lo,hi,latest,strict,*held=q
        require(type(i) is int and 1<=i<=e and type(strict) is bool,'bad sparse history cutoff')
        if i==e:
            require(entry is None and history==b'','unused terminal history opening')
            v=current
        else:
            rd=Reader(entry);v=View.read(rd);rd.done()
            require(type(history) is bytes and not len(history)%32,'invalid historical siblings')
            verify_inclusion(e,i-1,v.atom(i),hist,tuple(history[k:k+32] for k in range(0,len(history),32)))
        require((v.size,v.raw)==(n,raw) and (not held or len(held)==1 and Pin(*held[0])==v.pin),
                'wrong required past original or independently held native pin')
        hits=read(v.pin,'frequency',n,k,lo,hi,proof,bodies,latest=latest)
        if strict and hits:
            require(type(sides) is bytes and not len(sides)%32,'bad raw multiproof')
            verify_raw_records(n,raw,tuple(p for p,_ in hits),tuple(bodies),tuple(sides[p:p+32] for p in range(0,len(sides),32)))
        else:require(not sides,'unneeded raw siblings')
        result.append([[p,b] for p,b in hits])
    return [signed,result]


if __name__=='__main__':
    case,questions,*mode=sys.argv[1:]
    data=sys.stdin.buffer.read()
    if mode:
        require(mode==['--transport'],'unrecognized frequency history transport')
        from ordered_catalog_cold_crossover import unpack
        data=encode(unpack(data))
    sys.stdout.buffer.write(encode(receive(case,decode(Path(questions).read_bytes()),data)))
