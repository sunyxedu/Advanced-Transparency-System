"""Check exact old and later covering queries against a common source journal for every archived layout."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_mapper_ranges_extended import inventory,patterns
from check_sorted_edit_edges import config
from check_sorted_edit_source import execute
import check_shared_window_service as original
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import historical_layout_source as proof
from packed_scatter_history import Writer
from phase_range_cache import Retrospective
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed
import snapshot_window_service as native
import sorted_edit_raw_service as raw


def layout_for(algorithm,m,existing):
    if algorithm=='phase':
        return Retrospective([c.size for c in m.cuts[1:]],m.records)
    store=Writer(cutoff=4)
    for cut,rows in zip(m.cuts[1:],m.records,strict=True):
        store.publish(cut.size,rows)
    return store


def prepare(a):
    s,m,old=config(a)
    layout=layout_for(a.layout,m,old)
    mode={'digest':0,'ordered':1,'raw':2,'native':2,'relative':3}[a.authority]
    parent=Path('tmp/flat-sorted-source-2026-11-22')
    base=(parent/'approved/flat_sorted_source.id').read_text().strip()
    files=[];certified=[];claim=None
    if mode<=1:
        f=parent/(a.case+str(a.end))/'receipt'
        claim=verified_journal(s.host,base,f)
        files.append(f)
    elif mode==2:
        if a.authority=='raw':
            _,_,_,_,_,f,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
            pairs=[(s.trust.raw_image.hex(),f)]
        else:
            pairs=[(s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        for image,f in pairs:
            certified.append((bytes.fromhex(image),verified_journal(s.host,image,f)))
            files.append(f)
    data,expected,stats=proof.make(mode,s,m,old,layout,certified,base_image=bytes.fromhex(base),base_claim=claim)
    build=a.root/'approved'
    target=a.root/a.case/str(a.end)/a.job
    target.mkdir(exist_ok=True,parents=True)
    if (target/'receipt').exists() and (target/'input').read_bytes()!=data:
        raise ValueError('different existing certified input')
    (target/'input').write_bytes(data);(target/'expected').write_bytes(expected)
    stats.update(algorithm=a.layout,authority=a.authority,host=str(s.host),image=(build/'historical_layout_source.id').read_text().strip(),
        binary=str(build/'historical_layout_source.bin'),base_image=base,assumptions=list(map(str,files)))
    (target/'job.json').write_text(json.dumps(stats,sort_keys=True,indent=2)+'\n')
    return stats


def verify(a):
    s,m,original_archive=config(a)
    folder=a.root/a.case/str(a.end)/a.job
    specs=json.loads((folder/'job.json').read_text())
    layout=layout_for(specs['algorithm'],m,original_archive)
    mat=proof.Material(m,layout)
    cert=(folder/'receipt').read_bytes()
    image=specs['image'];base=bytes.fromhex(specs['base_image'])
    anchored,fees=proof.auth(s.host,image,base,cert)
    from flat_sorted_source import Anchor
    assert Anchor.parse(anchored).catalogue==mat.catalogue.root() and Anchor.parse(anchored).last==mat.cuts[-1]
    assert fees==(specs['height'],specs['worst_range'])
    report={}
    if specs['authority']=='raw':
        link=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
        ctx=caps.encode([cert,link])
        for label,req in patterns(s).items():
            packet,_=codec.encode(raw.build(s,mat,layout,req))
            ans,_=proof.cold('raw',s.trust,image,base,None,s.host,s.notes,req,ctx,codec.decode(packet))
            assert ans==replay.answers(s.raw,s.labels,req)
            report[label]=dict(queries=len(req),results=sum(map(len,ans)),proof_bytes=len(packet),context=len(ctx))
    else:
        for kind in ('ordinary','grouped'):
            all_old=s.requests[kind]
            batches=[('complete',all_old),('rare',questions(s,kind,False)),('popular',questions(s,kind,True))]
            batches.extend(('cut-'+str(t),[q for q in all_old if q[0]==t]) for t in range(len(mat.cuts)))
            for label,req in batches:
                if not req:
                    continue
                ctx=caps.encode([cert,compact_claim(kind,s.sources[kind],req),s.signature])
                packet,_=codec.encode(native.build(s,mat,layout,kind,req,mode='raw')[0])
                ans,_=proof.cold(kind,s.trust,image,base,s.images[kind],s.host,s.notes,req,ctx,codec.decode(packet))
                assert list(ans)==list(original.wanted(s,req))
                report[kind+'-'+label]=dict(questions=len(req),results=sum(map(len,ans)),proof_bytes=len(packet),context=len(ctx))
    result=dict(signed_size=s.sources['ordinary'][2],cut_sizes=[q.size for q in mat.cuts],fully_resolved_sha256=sha256(cert).hexdigest(),workloads=report)
    (folder/'source-queries.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify'))
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--authority',choices=('digest','ordered','native','raw','relative'),default='digest')
    p.add_argument('--layout',choices=('phase','online'),default='phase')
    p.add_argument('--threads',type=int,default=8)
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify}[a.action](a),sort_keys=True))
