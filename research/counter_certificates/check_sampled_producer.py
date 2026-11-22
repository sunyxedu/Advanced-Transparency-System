"""Check historical producer wire, native execution and archive space against the original sumdb repair trace."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from time import perf_counter
import os
import subprocess

import zstandard

from check_snapshot_hash_archive import source_frames
from check_ct_certified_service import policy as run_policy
from check_shared_window_service import open128
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import flat_sorted_source as flat
from rank_page_cover import Directory
import check_scaled_go_trace as source
import compact_snapshot_hash as compact
from ct_balance_log import route
import external_prefix_caps as caps
from monotone_graph import Reader
import rank_envelope_batch as ranks
from scaled_go_direct_source import CALENDAR
from shared_window_service import read_questions
import shared_window_codec as codec
from snapshot_hash_archive import Archive,Head,read
import snapshot_archive_wire as disk


ROOT=Path('tmp/sampled-native-archive-2026-11-22')
AREA=ROOT/'producer'
ORIGINAL=Path('tmp/go-scaled-direct-2026-11-22')
CASES=('previous-210','mixed-256','tip-single')
POLICIES={'full':'minimax-55','gap39':'minimax-28','gap157':'minimax-14','none':'minimax-0'}


def experiment(individual):
    if individual:
        policies={'full':'minimax-55','levels39':'minimax-28','individual39':'individual/gap39',
                  'zero-pruned':'individual/all'}
        return ROOT/'individual-producer',policies,('certified-128-dense',*CASES)
    return AREA,POLICIES,CASES


def check_caps(full,actual,pool,selector,model):
    from historical_digest_cache import Terms
    from snapshot_archive_shapes import Shapes
    assert len(full.pages)==len(actual.history)
    for original,restored in zip(full.history,actual.history,strict=True):
        assert original.dates==restored.dates and original.values==restored.values
    if selector.startswith('individual/'):
        if 'dag' not in model:
            model['dag']=Terms(full)
        dag=model['dag']
        retained={pool[i:i+32] for i in range(0,len(pool),32)}
        saved={dag.ids[h] for h in retained}
        for expected,loaded in zip(full.samples,actual.samples,strict=True):
            for epoch in set(expected.dates)|set(loaded.dates):
                cells=expected.at(epoch)
                assert loaded.at(epoch)=={k:v for k,v in cells.items() if v[1] in retained}
        fresh,worst,total=dag.evaluate(saved)
        epoch,rank,maximum=dag.witness(fresh,worst)
        population=sum(total[r] for r in dag.roots)
    else:
        for page,expected,loaded in zip(full.pages,full.samples,actual.samples,strict=True):
            if page.level in actual.levels:
                assert expected.dates==loaded.dates and expected.values==loaded.values
            else:
                assert not loaded.dates
        if 'shapes' not in model:
            model['shapes']=Shapes(full)
        maximum,population,epoch,rank=model['shapes'].singles(set(actual.levels))
    return dict(max_single_joins=maximum,joins_all_historical_positives=population,
                all_historical_positive_queries=sum(h.count for h in full.heads),worst_epoch=epoch,worst_rank=rank)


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


def unpack_program(blob):
    r=Reader(blob)
    assert r.take(8)==b'BHGoPr01'
    result=[]
    for _ in range(r.number(4)):
        t=r.number(4)
        nodes=[]
        for _ in range(r.number(4)):
            z=r.number(1)
            if z==0:
                nodes.append([0,r.number(8),r.take(32)])
            elif z==1:
                nodes.append([1,r.take(32),r.number(8),r.take(32)])
            else:
                assert z==2
                nodes.append(2)
        bodies=[r.take(r.number(4)) for _ in range(r.number(4))]
        result.append((t,[b'BHquery1',nodes,bodies]))
    r.done()
    return result


def prepare(individual=False):
    area,policies,cases=experiment(individual)
    area.mkdir(parents=True,exist_ok=True)
    raw,tree,labels,_,views,_,info=source.build(ORIGINAL,save=False)
    a=Archive()
    for n,items in zip(CALENDAR,source_frames(raw,labels,CALENDAR),strict=True):
        a.publish(n,items)
    original=open128('go')
    with run_policy(original.reader,original.wasm,original.trust.policy) as mapped:
        for i in range(0,len(raw),256):
            assert list(mapped(raw[i:i+256]))==list(map(tuple,labels[i:i+256]))
    auth=Path('tmp/flat-sorted-source-2026-11-22')
    image=(auth/'approved/flat_sorted_source.id').read_text().strip()
    receipt=auth/'go/receipt'
    old=flat.Material(original,Archive())
    prior=verified_journal(original.host,original.images['ordinary'],original.receipts['ordinary'])
    approved=flat.cold('ordinary',original.trust,image,receipt,original.images['ordinary'],prior,
                       original.signature,original.host,original.notes)
    for i in range(len(old.cuts)):
        cut=flat.read_cut(approved,*old.opening(i),original.ordinary.states[i])
        # read_cut also includes original release checks and catalogue inclusion on old roots.
        assert (a.heads[i].size,a.heads[i].count,a.heads[i].digest)==(cut.size,cut.count,cut.digest)
    report=dict(original_occurrence_refs=len(a.terms),shared_prehashed_raw_leaves=len(a.raw_hashes),
                original_sorted_receipt_bytes=receipt.stat().st_size,sorted_receipt_image=image,records=len(raw),shared_raw_body_bytes=sum(map(len,raw)),experimental_heads=len(a.heads),
                held_original_sizes=info['physical_held_sizes'],signed_size=71661705,policies={},tasks={})
    report['heads']=[[h.size,h.count,h.digest.hex(),h.page] for h in a.heads]
    (area/'raw').write_bytes(pack('>I',len(raw))+b''.join(field(x) for x in raw))
    restored=None
    model={}
    for key,name in policies.items():
        src=(ROOT/(name+'.archive')).read_bytes()
        store=disk.load(src,raw,sha256(src).digest())
        assert store.heads==a.heads
        packed=int.from_bytes(src[8:16],'big')
        pool=src[16+packed:]
        report['policies'][key]=dict(levels=sorted(store.levels),archive_bytes=len(src),physical_meta_bytes=packed,
                                     hash_pool_bytes=len(pool),inflated_metadata=zstandard.frame_content_size(src[16:16+packed]),sha256=sha256(src).hexdigest())
        if individual:
            report['policies'][key].update(check_caps(a,store,pool,name,model))
            assert report['policies'][key]['max_single_joins']==(39 if key in ('levels39','individual39') else 0)
        if key=='full': restored=store
    for case in cases:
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
        cover=bisect_left([0,*CALENDAR],max((r[5] for r in qs if r[4]<r[5]),default=0))
        for mode in ('historical','cover'):
            name=case+'-'+mode
            groups=defaultdict(list)
            order=defaultdict(list)
            for j,(i,n,_,k,lo,hi,last,_) in enumerate(qs):
                ep=i if mode=='historical' else cover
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
            (area/(name+'.job')).write_bytes(wire)
            (area/(name+'.gold')).write_bytes(gold)
            # Integer route encodings may exceed CBOR's native 64-bit domain. Store explicit fixed-width keys.
            (area/(name+'.service')).write_bytes(caps.encode([bytes(rawlink),sorted(unpaid.items()),checks,
                [[ep,[[k.to_bytes(32,'big'),l,h,f] for k,l,h,f in q],o] for ep,q,o in py_tasks]]))
            report['tasks'][name]=dict(queries=len(qs),roots=tasks,expected=sha256(gold).hexdigest(),
                                       raw_link_bytes=len(rawlink),native_program_bytes=len(gold))
    (area/'fixture.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def timed(policy,native=False,rotation=0,*,individual=False):
    area,policies,_=experiment(individual)
    info=json.loads((area/'fixture.json').read_bytes())
    r=Reader((area/'raw').read_bytes())
    original=[r.take(r.number(4)) for _ in range(r.number(4))]
    r.done()
    start=perf_counter()
    tree=Directory(TreeHash,True)
    for row in original:
        tree.append_leaf(TreeHash.leaf(row))
    raw_load=perf_counter()-start
    t=perf_counter()
    if native:
        child=subprocess.Popen([area/'native-disk',ROOT/(policies[policy]+'.archive'),area/'raw','serve'],
                               env=dict(os.environ,SAMPLED_ARCHIVE_PIN=info['policies'][policy]['sha256']),
                               stdin=subprocess.PIPE,stdout=subprocess.PIPE)
        assert child.stdout.read(8)==b'BHready1'
        heads=[Head(n,s,bytes.fromhex(h),p) for n,s,h,p in info['heads']]
    else:
        data=(ROOT/(policies[policy]+'.archive')).read_bytes()
        a=disk.load(data,original,bytes.fromhex(info['policies'][policy]['sha256']))
        heads=a.heads
    result=dict(restore_seconds=perf_counter()-t,shared_raw_tree_seconds=raw_load,tasks={})
    sequence=list(info['tasks'])
    start=rotation%len(sequence)
    for name in sequence[start:]+sequence[:start]:
        expected=info['tasks'][name]
        link,pins,golden,jobs=caps.decode((area/(name+'.service')).read_bytes())
        clean=[(epoch,[(int.from_bytes(k,'big'),lo,hi,last) for k,lo,hi,last in q],o) for epoch,q,o in jobs]
        request=(area/(name+'.job')).read_bytes()
        start=perf_counter()
        plain=[]
        hashes=pages=0
        if native:
            child.stdin.write(field(request))
            child.stdin.flush()
            size=int.from_bytes(child.stdout.read(4),'big')
            body=child.stdout.read(size)
            plain=unpack_program(body)
            hashes=pages=None
        else:
            for epoch,q,_ in clean:
                snap=a.snapshot(epoch)
                p=snap.prove(q,original)
                hashes+=snap.hashes
                pages+=len(snap.reads)
                plain.append((epoch,p))
        produced=perf_counter()
        compacted=[[epoch,compact.compact(heads[epoch],q,p)] for (epoch,q,_),(_,p) in zip(clean,plain,strict=True)]
        compacted_at=perf_counter()
        pins=dict(pins)
        geometry=ranks._params(len(original),pins)
        actual_link=bytearray()
        ranks._raw_packet(tree.at(len(original)),geometry,(),pins,actual_link)
        raw_link_at=perf_counter()
        payload,_=codec.encode([b'BHserved',bytes(actual_link),compacted])
        encoded=perf_counter()
        tag,rfc,opened=codec.decode(payload)
        assert tag==b'BHserved' and rfc==link and sha256(program(plain)).hexdigest()==expected['expected']
        parsed=Reader(rfc)
        ranks._read_raw(len(original),geometry,(),pins,{},parsed)
        parsed.done()
        for (epoch,p),(_,qs,order) in zip(opened,clean,strict=True):
            found=read(heads[epoch],qs,p)
            assert all(sha256(caps.encode(ans)).digest()==golden[j] for ans,j in zip(found,order,strict=True))
        result['tasks'][name]=dict(produce_seconds=produced-start,compact_seconds=compacted_at-produced,
                raw_link_seconds=raw_link_at-compacted_at,transport_seconds=encoded-raw_link_at,all_seconds=encoded-start,pages=pages,rehashes=hashes,
                transmission=len(payload),digest=sha256(payload).hexdigest())
    if native:
        child.stdin.close()
        if child.wait():
            raise RuntimeError('native producer failed')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=sorted({'prepare',*POLICIES,*experiment(True)[1]}))
    p.add_argument('--native',action='store_true')
    p.add_argument('--rotation',type=int,default=0)
    p.add_argument('--individual',action='store_true')
    opt=p.parse_args()
    print(json.dumps(prepare(opt.individual) if opt.action=='prepare' else timed(opt.action,opt.native,opt.rotation,individual=opt.individual),sort_keys=True))
