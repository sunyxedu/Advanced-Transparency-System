"""Check historical producer wire, native execution and archive space against the original sumdb repair trace."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from time import perf_counter

import zstandard

from check_snapshot_hash_archive import source_frames
import check_scaled_go_trace as source
import compact_snapshot_hash as compact
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader
import rank_envelope_batch as ranks
from scaled_go_direct_source import CALENDAR
from shared_window_service import read_questions
import shared_window_codec as codec
from snapshot_hash_archive import Archive,read
import snapshot_archive_wire as disk


ROOT=Path('tmp/sampled-native-archive-2026-11-22')
AREA=ROOT/'producer'
ORIGINAL=Path('tmp/go-scaled-direct-2026-11-22')
CASES=('previous-210','mixed-256','tip-single')
POLICIES={'full':'minimax-55','gap39':'minimax-28','gap157':'minimax-14','none':'minimax-0'}


def field(data):
    return pack('>I',len(data))+data


def program(jobs):
    buf=bytearray(b'BHGoPr01'+pack('>I',len(jobs)))
    for epoch,packet in jobs:
        tag,nodes,bodies=packet
        assert tag==b'BHquery1'
        buf+=pack('>II',epoch,len(nodes))
        for node in nodes:
            if node==2:
                buf.append(2)
            elif node[0]==0:
                _,n,h=node
                buf+=b'\0'+pack('>Q',n)+h
            else:
                _,k,pos,h=node
                buf+=b'\1'+k+pack('>Q',pos)+h
        buf+=pack('>I',len(bodies))
        for data in bodies:
            buf+=field(data)
    return bytes(buf)


def prepare():
    AREA.mkdir(parents=True,exist_ok=True)
    raw,tree,labels,_,views,_,info=source.build(ORIGINAL,save=False)
    a=Archive()
    for n,items in zip(CALENDAR,source_frames(raw,labels,CALENDAR),strict=True):
        a.publish(n,items)
    report=dict(records=len(raw),shared_raw_body_bytes=sum(map(len,raw)),experimental_heads=len(a.heads),
                held_original_sizes=info['physical_held_sizes'],signed_size=71661705,policies={},tasks={})
    (AREA/'raw').write_bytes(pack('>I',len(raw))+b''.join(field(x) for x in raw))
    restored=None
    for key,name in POLICIES.items():
        src=(ROOT/(name+'.archive')).read_bytes()
        store=disk.load(src,raw,sha256(src).digest())
        assert store.heads==a.heads
        packed=int.from_bytes(src[8:16],'big')
        meta=zstandard.ZstdDecompressor().decompress(src[16:16+packed])
        pool=src[16+packed:]
        (AREA/(key+'.resident')).write_bytes(field(meta)+pool)
        report['policies'][key]=dict(levels=sorted(store.levels),archive_bytes=len(src),physical_meta_bytes=packed,
                                     hash_pool_bytes=len(pool),inflated_metadata=len(meta),sha256=sha256(src).hexdigest())
        if key=='full': restored=store
    for case in CASES:
        qs=read_questions(codec.decode((ORIGINAL/case/'request').read_bytes()))
        checks=caps.decode((ORIGINAL/case/'golden').read_bytes())
        pins={n:h for _,n,h,*_ in qs}
        assert all(tree.at(n).root==h for n,h in pins.items())
        assert all(views[i].mapping==aux and hi<=n<=views[i].size for i,n,_,_,_,hi,_,aux in qs)
        unpaid={n:h for n,h in pins.items() if n not in (0,*CALENDAR)}
        unpaid[len(raw)]=tree.at(len(raw)).root
        geometry=ranks._params(len(raw),unpaid)
        rawlink=bytearray()
        ranks._raw_packet(tree.at(len(raw)),geometry,(),unpaid,rawlink)
        trace=Reader(bytes(rawlink))
        ranks._read_raw(len(raw),geometry,(),unpaid,{},trace)
        trace.done()
        for mode in ('historical','cover'):
            name=case+'-'+mode
            groups=defaultdict(list)
            order=defaultdict(list)
            for j,(i,n,_,k,lo,hi,last,_) in enumerate(qs):
                ep=i if mode=='historical' else bisect_left([0,*CALENDAR],max((r[5] for r in qs if r[4]<r[5]),default=0))
                groups[ep].append((route(k),lo,hi,last))
                order[ep].append(j)
            tasks=sorted(groups)
            wire=bytearray(pack('>I',len(tasks)))
            py_tasks=[]
            plain=[]
            for ep in tasks:
                rows=groups[ep]
                wire+=pack('>II',ep,len(rows))
                for k,lo,hi,last in rows:
                    wire+=k.to_bytes(32,'big')+pack('>QQ?',lo,hi,last)
                p=restored.snapshot(ep).prove(rows,raw)
                plain.append((ep,p))
                found=read(a.heads[ep],rows,p)
                assert all(sha256(caps.encode(row)).digest()==checks[j] for row,j in zip(found,order[ep],strict=True))
                py_tasks.append([ep,[list(q) for q in rows],order[ep]])
            gold=program(plain)
            (AREA/(name+'.job')).write_bytes(wire)
            (AREA/(name+'.gold')).write_bytes(gold)
            # Integer route encodings may exceed CBOR's native 64-bit domain. Store explicit fixed-width keys.
            (AREA/(name+'.service')).write_bytes(caps.encode([bytes(rawlink),checks,
                [[ep,[[k.to_bytes(32,'big'),l,h,f] for k,l,h,f in q],o] for ep,q,o in py_tasks]]))
            report['tasks'][name]=dict(queries=len(qs),roots=tasks,expected=sha256(gold).hexdigest(),
                                       raw_link_bytes=len(rawlink),native_program_bytes=len(gold))
    (AREA/'fixture.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def timed(policy):
    info=json.loads((AREA/'fixture.json').read_bytes())
    r=Reader((AREA/'raw').read_bytes())
    original=[r.take(r.number(4)) for _ in range(r.number(4))]
    r.done()
    t=perf_counter()
    data=(ROOT/(POLICIES[policy]+'.archive')).read_bytes()
    a=disk.load(data,original,bytes.fromhex(info['policies'][policy]['sha256']))
    result=dict(restore_seconds=perf_counter()-t,tasks={})
    for name,expected in info['tasks'].items():
        link,golden,jobs=caps.decode((AREA/(name+'.service')).read_bytes())
        clean=[(epoch,[(int.from_bytes(k,'big'),lo,hi,last) for k,lo,hi,last in q],o) for epoch,q,o in jobs]
        start=perf_counter()
        plain=[]
        hashes=pages=0
        for epoch,q,_ in clean:
            snap=a.snapshot(epoch)
            p=snap.prove(q,original)
            hashes+=snap.hashes
            pages+=len(snap.reads)
            plain.append((epoch,p))
        produced=perf_counter()
        compacted=[[epoch,compact.compact(a.heads[epoch],q,p)] for (epoch,q,_),(_,p) in zip(clean,plain,strict=True)]
        compacted_at=perf_counter()
        payload,_=codec.encode([b'BHserved',link,compacted])
        encoded=perf_counter()
        tag,rfc,opened=codec.decode(payload)
        assert tag==b'BHserved' and rfc==link and sha256(program(plain)).hexdigest()==expected['expected']
        for (epoch,p),(_,qs,order) in zip(opened,clean,strict=True):
            found=read(a.heads[epoch],qs,p)
            assert all(sha256(caps.encode(ans)).digest()==golden[j] for ans,j in zip(found,order,strict=True))
        result['tasks'][name]=dict(produce_seconds=produced-start,compact_seconds=compacted_at-produced,
                transport_seconds=encoded-compacted_at,all_seconds=encoded-start,pages=pages,rehashes=hashes,
                transmission=len(payload),digest=sha256(payload).hexdigest())
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=['prepare',*POLICIES])
    opt=p.parse_args()
    print(json.dumps(prepare() if opt.action=='prepare' else timed(opt.action),sort_keys=True))
