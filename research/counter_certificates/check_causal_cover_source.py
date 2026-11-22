"""Verify the online cover calendar from genesis or an independently sealed actual earlier state."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_mapper_ranges_extended import patterns,inventory
from check_sorted_edit_edges import config
from check_sorted_edit_source import execute,reject
import check_shared_window_service as original
import causal_cover_source as causal
import covering_history as cv
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed


def prepare(a):
    s,m,old=config(a)
    ends=[c.size for c in m.cuts]
    first,last=ends.index(a.start),ends.index(a.stop if a.stop is not None else a.end)
    stream=causal.Stream(s,m,start=first,stop=last)
    home=a.root/a.case/str(a.end)
    seeded=None
    build=a.root/('seeded-approved' if a.seed_image else 'causal-approved')
    binary='seeded_causal_cover' if a.seed_image else 'causal_cover'
    image=(build/(binary+'.id')).read_text().strip()
    if a.seed_image:
        seed=a.seed_image.read_text().strip()
        covers=(a.root/'cover-approved/covering_history.id').read_text().strip()
        base=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
        seeded=tuple(bytes.fromhex(x) for x in (seed,covers,base))
    previous=None;parents=[];values=[]
    if a.seed_receipt:
        assert seeded is not None and a.parent is None
        previous=verified_journal(s.host,seed,a.seed_receipt);parents.append(a.seed_receipt)
    elif a.parent:
        f=home/a.parent/'receipt'
        previous=verified_journal(s.host,image,f)
        parents.append(f)
    if a.authority!='core':
        assert last==len(m.frames)
        if a.authority=='raw':
            _,_,_,_,_,f,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
            sources=[(s.trust.raw_image.hex(),f)]
        else:
            sources=[(s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        for program,f in sources:
            values.append((bytes.fromhex(program),verified_journal(s.host,program,f)))
            parents.append(f)
    data,claim=causal.make(bytes.fromhex(image),s,m,stream,first,last,previous,values,seeded=seeded)
    dest=home/a.job;dest.mkdir(exist_ok=True,parents=True)
    if (dest/'receipt').is_file() and (dest/'input').read_bytes()!=data:
        raise ValueError('existing authenticated online job differs')
    (dest/'input').write_bytes(data);(dest/'expected').write_bytes(claim)
    stats=dict(host=str(s.host),binary=str(build/(binary+'.bin')),image=image,bytes=len(data),assumptions=list(map(str,parents)),
               seed_ids=[x.hex() for x in seeded] if seeded else [],authority=a.authority,start=a.start,stop=ends[last],minimum_live_count=stream.lower,
               active_height=stream.bands[-1].height,active_hidden=stream.bands[-1].hidden,
               frozen=len(stream.closed_bands),old_frozen=stream.states[first].closed,
               transitions=sum(e[:1]==b'\0' for e in stream.events),freezes=sum(e[:1]==b'\1' for e in stream.events),
               new_postings=len(stream.rows),event_bytes=sum(map(len,stream.events)),catalogue=stream.catalogue.root().hex())
    (dest/'job.json').write_text(json.dumps(stats,indent=2,sort_keys=True)+'\n')
    return stats


def verify(a):
    s,m,old=config(a)
    folder=a.root/a.case/str(a.end)/a.job
    job=json.loads((folder/'job.json').read_bytes())
    stream=causal.Stream(s,m,start=len(m.frames),stop=len(m.frames))
    receipt=(folder/'receipt').read_bytes()
    image=bytes.fromhex(job['image'])
    seeded=tuple(bytes.fromhex(x) for x in job.get('seed_ids',())) or None
    report={}
    for kind in (['raw'] if job['authority']=='raw' else ['ordinary','grouped']):
        if kind=='raw':
            qs=patterns(s)
            link=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
        else:
            qs={'all':s.requests[kind],'rare':questions(s,kind,False),'popular':questions(s,kind,True)}
        for name,req in qs.items():
            if kind=='raw':
                ctx=caps.encode([receipt,link]);truth=replay.answers(s.raw,s.labels,req);issuer=None
            else:
                ctx=caps.encode([receipt,compact_claim(kind,s.sources[kind],req),s.signature]);truth=original.wanted(s,req);issuer=s.images[kind]
            opened,w=causal.opened(kind,s.trust,image,issuer,s.host,s.notes,req,ctx,seeded=seeded)
            assert opened[2]==stream.catalogue.root() and w==stream.bands[-1].hidden
            stats={}
            for rule in ('cut','window','shared-live','cut-live'):
                known=rule.endswith('-live')
                packet=cv.build(s,m,stream,kind,req,early=rule=='window',shared=rule=='shared-live',known_live=known)
                wire,_=codec.encode(packet)
                actual=cv.read(kind,opened,req,codec.decode(wire),live_max=w)
                assert list(actual)==list(truth)
                stats[rule]=dict(bytes=len(wire),roots=len(packet[-2])+int(packet[-1] is not None) if known else len(packet[-1]),results=sum(map(len,actual)))
            report[kind+'-'+name]=dict(requests=len(req),context=len(ctx),modes=stats)
    res=dict(signed_size=s.sources['ordinary'][2],original_size=a.end,receipt_sha256=sha256(receipt).hexdigest(),modes=report)
    (folder/'source-queries.json').write_text(json.dumps(res,sort_keys=True,indent=2)+'\n')
    return res


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify'))
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--start',type=int,default=0)
    p.add_argument('--stop',type=int)
    p.add_argument('--parent')
    p.add_argument('--authority',choices=('core','raw','native'),default='core')
    p.add_argument('--threads',type=int,default=12)
    p.add_argument('--seed-receipt',type=Path)
    p.add_argument('--seed-image',type=Path)
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify}[a.action](a),sort_keys=True))
