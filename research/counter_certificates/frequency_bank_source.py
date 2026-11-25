"""Construct and independently verify a frequency-bank view from an original CPCARRY1 assumption."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from build_frequency_bank_source import AREA,GUEST
from carry_cut_splice_input import input_for
import checkpoint_manifest
from check_causal_cochange_origin import public
from check_ordered_catalog_source import HOST,field
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from external_prefix_caps import decode,encode
import fork_checkpoint
from incidence_directory import GENESIS,Pin,Publisher
from incidence_query import read
from monotone_graph import Reader
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
import shared_window_genesis_head as signed_head
from vindex_external_audit import SourceValues
from vindex_history import verify_raw_records


IMAGE=AREA/'approved'/(GUEST+'.id')
PROGRAM=AREA/'approved'/(GUEST+'.bin')


def prepare(case,size):
    original=input_for(case,size)
    keys=sorted(original.names)
    dates=[stage['end'] for stage in original.stages]
    with closing(SourceValues(original.archive,existing=True)) as store:
        records=[store.rows(i) for i in range(size)]
        raw_roots=[store.subroot(0,n) for n in dates]
    true_hashes=[TreeHash.leaf(body) for body in records]
    by_position=defaultdict(list)
    for k in keys:
        for p in original.names[k]:
            by_position[p].append(k)
    job=bytearray(b'FQinput1'+original.trust.raw_image+field(original.prior)+pack('>I',len(keys)))
    slots={}
    for k in keys:
        slots.setdefault('name',len(job)+4)
        job.extend(field(k))
    out=bytearray(b'FQsrc001'+original.trust.raw_image+original.trust.policy+sha256(original.prior).digest()+pack('>I',len(dates)))
    chain=fork_checkpoint.EMPTY_CHAIN
    owner=Publisher('frequency')
    snapshots=[]
    rows=[]
    base=0
    for n,root in zip(dates,raw_roots,strict=True):
        manifest,_=checkpoint_manifest.make(original.trust.policy,base,records[base:n],[by_position[p] for p in range(base,n)])
        require(len(manifest.roots)==len(aligned_widths(base,n)),'inconsistent true raw interval')
        chain=fork_checkpoint.append(chain,manifest.statement())
        job.extend(pack('>I',n-base))
        slots.setdefault('tile',len(job))
        job.extend(b''.join(manifest.roots))
        positions=sorted(p for p in range(base,n) if by_position[p])
        idx={p:i for i,p in enumerate(positions)}
        job.extend(pack('>I',len(positions)))
        for p in positions:
            job.extend(pack('>I',p-base))
            slots.setdefault('raw_hash',len(job))
            job.extend(true_hashes[p])
        groups=[]
        for i,k in enumerate(keys):
            ps=original.names[k]
            active=ps[bisect_left(ps,base):bisect_left(ps,n)]
            if active:
                groups.append((i,active))
        job.extend(pack('>I',len(groups)))
        for i,active in groups:
            job.extend(pack('>II',i,len(active)))
            if len(active)>1:
                slots.setdefault('second_index',len(job)+4)
            for p in active:
                job.extend(pack('>I',idx[p]))
        snap,_,cost=owner.append([(keys[i],[(p,true_hashes[p]) for p in ps]) for i,ps in groups])
        out.extend(pack('>Q',n)+root+chain+pack('>QQQQ',*snap.pin.fields()[:4])+snap.pin.births+snap.pin.banks)
        snapshots.append(snap)
        rows.append(dict(raw=n,root=root.hex(),**cost,pin=[*snap.pin.fields()[:4],snap.pin.births.hex(),snap.pin.banks.hex()]))
        base=n
    require(original.prior==fork_checkpoint.source_journal(original.trust.policy,size,len(dates),chain),
            'reference reconstruction did not match genuine complete source')
    return SimpleNamespace(original=original,records=records,dates=dates,raw_roots=raw_roots,job=bytes(job),
                           expected=bytes(out),slots=slots,owner=owner,snapshots=snapshots,stages=rows)


def read_journal(raw,trust,signed,notes,*,compact=False):
    r=Reader(raw)
    require(trust.parts[2]==2 and trust.rules().initial_vm==fork_checkpoint.EMPTY_CHAIN and
            r.take(8)==b'FQsrc001' and r.take(32)==trust.raw_image and r.take(32)==trust.policy,
            'unregistered original mapper, genesis, or target role')
    parent=r.take(32)
    epochs=r.number(4)
    require(0<epochs<trust.rules().stride,'wrong authorized historical source extent')
    prev_end,prev=0,GENESIS
    views=[]
    for _ in range(epochs):
        n,root,chain=r.number(8),r.take(32), r.take(32)
        pin=Pin(*(r.number(8) for _ in range(4)),r.take(32),r.take(32))
        require(prev_end<n and prev.through<=pin.through<=n and prev.occurrences<=pin.occurrences and
                prev.incidence<=pin.incidence and prev.keys<=pin.keys,'invalid authenticated historical dimension')
        views.append((n,root,pin))
        prev_end,prev=n,pin
    r.done()
    require(parent==sha256(fork_checkpoint.source_journal(trust.policy,n,epochs,chain)).digest(),'wrong original receipt binding')
    if compact:
        external,_=signed_head.read_digest(trust.origin,n,root,signed,notes)
    else:
        external,_=signed_link(trust.origin,signed,SimpleNamespace(size=n,raw=root),notes)
    return views,external


def receive(case,questions,packet):
    tag,certificate,external,openings=decode(packet)
    if questions and type(questions[0]) is int:
        questions=[questions]
    require(tag in (b'FQcold01',b'FQcold02') and len(questions)==len(openings),'unexpected frequency query packet')
    _,trust,_,_,notes=public(case)
    with TemporaryDirectory() as tmp:
        proof=Path(tmp)/'receipt'
        proof.write_bytes(certificate)
        journal=verified_journal(HOST,IMAGE.read_text().strip(),proof)
    views,size=read_journal(journal,trust,external,notes,compact=tag==b'FQcold02')
    found=[]
    for question,(cut,bodies,frontier) in zip(questions,openings,strict=True):
        if len(question)==7:
            question=[*question,False]
        epoch,n,pin,key,lo,hi,last,strict,*held=question
        require(type(epoch) is int and 0<epoch<=len(views) and views[epoch-1][:2]==(n,pin) and type(strict) is bool,
                'wrong held original raw source, issue, or role')
        require(not held or len(held)==1 and Pin(*held[0])==views[epoch-1][2],
                'wrong independently held frequency snapshot')
        hits=read(views[epoch-1][2],'frequency',n,key,lo,hi,cut,bodies,latest=last)
        if strict and hits:
            require(type(frontier) is bytes and not len(frontier)%32,'invalid raw frontier')
            verify_raw_records(n,pin,tuple(p for p,_ in hits),tuple(bodies),
                               tuple(frontier[i:i+32] for i in range(0,len(frontier),32)))
        else:
            require(not frontier,'unneeded additional raw proof')
        found.append([[p,b] for p,b in hits])
    return [size,found]


if __name__=='__main__':
    case,queries,*mode=sys.argv[1:]
    packet=sys.stdin.buffer.read()
    if mode:
        require(mode==['--transport'],'unrecognized receipt framing')
        from ordered_catalog_cold_crossover import unpack
        packet=encode(unpack(packet))
    sys.stdout.buffer.write(encode(receive(case,decode(Path(queries).read_bytes()),packet)))
