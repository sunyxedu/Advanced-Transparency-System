"""Produce one original-source transition with a sparse authenticated edit over chronological certificate slots."""

from hashlib import sha256
from struct import pack
from monotone_graph import Reader,field
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from sorted_edit_source import peaks
from validity_history import History
import validity_step as step


def unwrap(journal,image,bootstrap,flat,*,allow_core=False):
    tag=journal[:8]
    require(tag==b'AVlive01' or allow_core and tag==b'AVwork01','unendorsed live source')
    require(journal[8:104]==image+bootstrap+flat,'unapproved validity bootstrap or recursion program')
    inner=journal[104:]
    require(inner[:8]==(b'AVclm001' if tag==b'AVlive01' else b'AVcore01') and inner[8:42]==b'\1\0'+bytes(32),
            'inconsistent internal validity provenance')
    return inner


def previous(claim,image,bootstrap,flat,prior,policy,cut,history):
    if claim[:8] in (b'AVclm001',b'AVcore01'):
        require(prior==bootstrap and claim[:8]==b'AVclm001','incorrect initial program')
        mode=1
    else:
        require(prior==image,'incorrect recursive signer')
        claim=unwrap(claim,image,bootstrap,flat,allow_core=True);mode=2
    r=Reader(claim);kind=r.take(8);source=r.number(1)
    require(source in (0,1) and r.number(1)==0 and r.take(32)==(bytes(32) if source else flat)
            and r.take(32)==policy,'wrong historical bootstrap')
    origin=r.number(4),r.number(8),r.take(32),r.take(32)
    trust=r.number(4),r.number(4),r.number(8),r.take(32)
    require(origin==(cut.epoch,cut.size,cut.raw,cut.chain) and trust==(len(history.rows),len(history.keys),len(history.objects),history.root),
            'old root or raw state differs')
    if kind==b'AVclm001':
        n=r.number(1);require(1<=n<=2,'missing original authority');r.take(n*64)
    r.done()
    return mode


def make(s,m,start,stop,identities,prior,issuers):
    image,bootstrap,flat=identities
    before=m.cuts[start];end=m.cuts[stop]
    old_rows=sorted(row for batch in m.records[:start] for row in batch)
    fresh=sorted(row for batch in m.records[start:stop] for row in batch)
    old=History(old_rows)
    current=History(sorted([*old_rows,*fresh]))
    order=sorted(range(len(fresh)),key=lambda i:(fresh[i][1],i))
    extra,root,d,stats=step.make(old,before.size,fresh,order)
    require(step.verify(len(old.objects),len(old.keys),old.root,before.size,fresh,order,extra)==(root,d)==(current.root,len(current.keys)),
            'root-only update differs from independent source recomputation')
    body=bytearray(b'AVupd001'+image+bootstrap+flat+m.policy)
    if prior is None:
        require(start==0 and stop>start,'unverified prior anchor')
        body.append(0)
    else:
        original,journal=prior
        mode=previous(journal,image,bootstrap,flat,original,m.policy,before,old)
        body.extend(bytes([mode])+field(journal))
    body.extend(peaks(s.tree.at(before.size),before.size))
    body.extend(pack('>II',stop-start,len(fresh)))
    ids={}
    for i,(k,pos,v) in enumerate(fresh):
        ids[k,pos]=i;body.extend(k.to_bytes(32,'big')+pack('>Q',pos)+v)
    for t,rows in enumerate(m.records[start:stop],start):
        a,b=m.cuts[t].size,m.cuts[t+1].size
        groups=[]
        for k,p,h in rows:
            if not groups or k!=groups[-1][0]:groups.append((k,[]))
            groups[-1][1].append(ids[k,p])
        body.extend(pack('>II',b-a,len(groups)))
        for width in aligned_widths(a,b):
            body.extend(s.tree.at(b).subroot(a,width));a+=width
        for k,ranks in groups:
            body.extend(k.to_bytes(32,'big')+pack('>I',len(ranks)))
            body.extend(b''.join(pack('>I',j) for j in ranks))
    body.extend(b''.join(pack('>I',i) for i in order)+extra)
    body.extend(bytes([len(issuers)])+b''.join(i+field(j) for i,j in issuers))
    refs=b''.join(i+sha256(j).digest() for i,j in issuers)
    tag=(b'AVlive01' if issuers else b'AVwork01')+image+bootstrap+flat
    inner=(b'AVclm001' if issuers else b'AVcore01')+b'\1\0'+bytes(32)+m.policy
    inner+=pack('>IQ',end.epoch,end.size)+end.raw+end.chain+pack('>IIQ',end.count,d,len(current.objects))+root
    if issuers:inner+=bytes([len(issuers)])+refs
    return bytes(body),tag+inner,stats
