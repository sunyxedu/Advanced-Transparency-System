"""Exercise current and old data, complete range answers, retained anchors and ordinary original-source controls."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time
import zstandard

from check_four_slot_windows import query_fixture
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import inputs,calendar
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from original_anchor_service import Service,read
from original_anchor_archive import Reopened,freeze
from rank_page_cover import Directory
from multihead_repair_receiver import best_transport

OUT=Path('tmp/original-anchor-projection-2026-11-23')


def publish(rows,labels,leaves,dates,mode,price):
    service=Service(rows,leaves,mode,price=price)
    start=0
    for end in dates:
        service.publish(end,labels[start:end]);start=end
    return service


def reject(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('invalid historical response accepted')


def synthetic():
    rows=[sha256(str(i).encode()).digest() for i in range(96)]
    rng=Random(5434);keys=[b'hot',b'common',b'rare',b'new',b'absent']
    labels=[tuple(k for k,yes in zip(keys,(i%13!=5,(i//7)%2==0,i in (3,45,87),i>=80,False)) if yes)
            for i in range(len(rows))]
    leaves=[TreeHash.leaf(r) for r in rows];tree=Directory(TreeHash,True)
    for h in leaves:tree.append_leaf(h)
    dates=[3,7,9,15,16,21,33,50,66,80,96];checks=0
    for mode in ('raw','runs','leaf','hybrid','uniform','uniform-last','rank'):
        s=publish(rows,labels,leaves,dates,mode,2)
        archive_bytes,_=freeze(s);held=[s.directory.root(e) for e in range(len(dates)+1)]
        s=Reopened(archive_bytes,rows,leaves,s.raw_roots)
        assert [s.directory.root(e) for e in range(len(held))]==held
        for e,n in enumerate([0,*dates]):
            for key in keys:
                for latest in (True,False):
                    stop=rng.randrange(n+1);lo=rng.randrange(stop+1)
                    for lo,hi in ((0,n),(lo,stop),(stop,stop)):
                        q=key,hi,tree.at(hi).root,lo,hi,latest
                        expected=[(i,rows[i]) for i in range(lo,hi) if key in labels[i]]
                        if latest:expected=expected[-1:]
                        packet=s.reply(e,q,tree.at(n))
                        assert list(read(s.directory.layout,s.directory.root(e),n,tree.at(n).root,q,packet))==expected
                        if expected and checks%7==0:
                            def verify(v):return read(s.directory.layout,s.directory.root(e),n,tree.at(n).root,q,caps.encode(v))
                            x=caps.decode(packet);x[3][0]+=b'!';reject(lambda:verify(x))
                            x=caps.decode(packet);x[3].pop();reject(lambda:verify(x))
                            if latest:
                                x=caps.decode(packet);x[1]=None;reject(lambda:verify(x))
                        checks+=1
    print(checks,'full, latest and absent original historical window answers')


def check(case,width,rank_only):
    n=SAMPLES[case]
    rows,labels,leaves,source,trust,_=inputs(case,n)
    dates=calendar(case,n,width)
    raw,sample,views,queries=query_fixture(case,width)
    assert raw==rows and sample.tree.at(n).root==source.tree.at(n).root
    directory=OUT/(case+str(n));directory.mkdir(exist_ok=True,parents=True)
    existing=directory/'results.json'
    results=json.loads(existing.read_text()) if rank_only and existing.exists() else {}
    zipper=zstandard.ZstdCompressor(level=9)
    modes=[('rank',2),('rank',16)]
    if not rank_only:
        modes=[('raw',0),('leaf',1),('runs',1),('hybrid',1),('hybrid',4),('hybrid',16),
               ('uniform',1),('uniform-last',1),*modes]
    for mode,price in modes:
        start=process_time()
        s=publish(rows,labels,leaves,dates,mode,price)
        cpu=process_time()-start;controls=Counter();answer_digest=sha256();tip=[]
        assert s.raw_roots==[v.raw for v in views]
        packed,on_demand=freeze(s);name=mode+str(price)
        path=directory/(name+'.archive');path.write_bytes(packed)
        frozen=dict(operand_references=s.operands,run_leaves=s.run_count,
                    run_nodes=sum(seq.nodes for seq in s.keys.values()),archive_bytes=len(packed),
                    archive_bytes_without_extra_raw_hashes=on_demand,
                    additional_non_native_hashes=len(s.raw.values.keys()-s.raw.native),
                    directory_archive_bytes=s.directory.packed()["archive_bytes"])
        old=[s.directory.root(e) for e in range(len(dates)+1)]
        s=Reopened(path.read_bytes(),rows,leaves,[v.raw for v in views])
        assert old==[s.directory.root(e) for e in range(len(old))]
        start=process_time()
        for e,size,q,_,expected in queries:
            packet=s.reply(e,q,source.tree.at(size))
            outputs=read(s.directory.layout,s.directory.root(e),size,views[e].raw,q,packet)
            assert outputs==expected
            for p,v in outputs:answer_digest.update(p.to_bytes(8,'big')+sha256(v).digest())
            decoded=caps.decode(packet)
            controls['complete_packet_bytes']+=len(packet)
            controls['zstd_packet_bytes']+=len(zipper.compress(packet))+3
            controls['extra_raw_digest_words']+=len(decoded[4])
            controls['returned_positions']+=len(outputs)
            if e==len(dates):tip.append(packet)
        served=process_time()-start
        suffix,codec=best_transport(tip)
        result=dict(**controls,**frozen,rows=n,epochs=len(dates),queries=len(queries),
                    publish_cpu=cpu,query_and_verify_cpu=served,
                    last_full_batch_bytes=len(suffix),last_codec=codec,answer_digest=answer_digest.hexdigest())
        results[name]=result
        print(case,name,result['operand_references'],result['run_leaves'],result['zstd_packet_bytes'],flush=True)
    assert len({s['answer_digest'] for s in results.values()})==1
    (directory/'results.json').write_text(json.dumps(results,indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('--width',type=int,default=32)
    p.add_argument('--rank-only',action='store_true')
    a=p.parse_args()
    if a.case=='synthetic':synthetic()
    else:check(a.case,a.width,a.rank_only)
