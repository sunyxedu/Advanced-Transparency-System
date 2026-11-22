"""Check a capacity-sized family of real lookup roots at every published and unpublished raw count."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_mapper_ranges_extended import inventory,patterns
from check_sorted_edit_edges import config
from check_sorted_edit_source import execute,reject
import check_shared_window_service as original
import covering_history as cv
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
from pascal_range_index import exact_height
import raw_window_replay as replay
import shared_window_codec as codec
import shared_window_genesis_head as signed


def setup(a):
    s,m,old=config(a)
    rows=[(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)]
    covers=cv.Material(rows,m.cuts[-1].size)
    return s,m,old,covers


def prepare(a):
    s,m,old,c=setup(a)
    mode={'existing':0,'raw':1,'native':1,'relative':2}[a.authority]
    static=Path('tmp/flat-sorted-source-2026-11-22')
    base=(static/'approved/flat_sorted_source.id').read_text().strip()
    parents=[];values=[];prior=None
    if mode==0:
        f=static/(a.case if a.end==128 else a.case+str(a.end))/'receipt'
        prior=verified_journal(s.host,base,f)
        parents.append(f)
    elif mode==1:
        if a.authority=='raw':
            _,_,_,_,_,f,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
            pairs=[(s.trust.raw_image.hex(),f)]
        else:
            pairs=[(s.images[k],s.receipts[k]) for k in ('ordinary','grouped')]
        for image,f in pairs:
            values.append((bytes.fromhex(image),verified_journal(s.host,image,f)));parents.append(f)
    data,claim=cv.make(mode,s,m,old,c,values,bootstrap=bytes.fromhex(base),claim=prior)
    build=a.root/'cover-approved';dest=a.root/a.case/str(a.end)/a.job
    dest.mkdir(exist_ok=True,parents=True)
    if (dest/'receipt').exists() and (dest/'input').read_bytes()!=data:
        raise ValueError('different existing cover proof')
    (dest/'input').write_bytes(data);(dest/'expected').write_bytes(claim)
    meta=dict(host=str(s.host),image=(build/'covering_history.id').read_text().strip(),binary=str(build/'covering_history.bin'),
              base_image=base,authority=a.authority,native_calendar=[cut.size for cut in m.cuts],assumptions=list(map(str,parents)),
              total_occurrences=len(c.rows),covers=len(c.bands),raw_count=a.end,bytes=len(data),catalogue=c.catalogue.root().hex(),
              total_retained_leaves=sum(b.count for b in c.bands),total_retained_joins=sum(max(0,b.count-1) for b in c.bands),
              bands=[[b.first,b.size,b.lower,b.count,b.height,b.hidden] for b in c.bands])
    (dest/'job.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    return meta


def verify(a):
    s,m,old,c=setup(a)
    home=a.root/a.case/str(a.end)/a.job
    meta=json.loads((home/'job.json').read_bytes())
    receipt=(home/'receipt').read_bytes()
    image=meta['image'];base=bytes.fromhex(meta['base_image'])
    report={}
    for kind in (['raw'] if meta['authority']=='raw' else ['ordinary','grouped']):
        if kind=='raw':
            sets=patterns(s)
            rng=Random(370)
            all_sizes=[]
            names=sorted({v for vals in s.labels for v in vals})
            for n in range(a.end+1):
                lo,hi=sorted((rng.randrange(n+1),rng.randrange(n+1)))
                all_sizes.append([n,s.tree.at(n).root,names[rng.randrange(len(names))],lo,hi,bool(n%2)])
            sets['every-raw-cut']=all_sizes
        else:
            sets={'full':s.requests[kind],'rare':questions(s,kind,False),'popular':questions(s,kind,True)}
        for name,q in sets.items():
            if kind=='raw':
                link=signed.prove(s.trust.origin,s.signature,s.tree,a.end,s.notes,digest_only=True)
                ctx=caps.encode([receipt,link]);issuer=None;truth=replay.answers(s.raw,s.labels,q)
            else:
                ctx=caps.encode([receipt,compact_claim(kind,s.sources[kind],q),s.signature])
                issuer=s.images[kind];truth=original.wanted(s,q)
            packet=cv.build(s,m,c,kind,q)
            approved=cv.open_source(kind,s.trust,image,base,issuer,s.host,s.notes,q,ctx)
            wire,_=codec.encode(packet)
            values=cv.read(kind,approved,q,codec.decode(wire))
            assert list(values)==list(truth)
            if name in ('rare','every-raw-cut'):
                bad=codec.decode(wire)
                if bad[-1]:
                    x=bad[-1][-1][1]
                    bad[-1][-1][1]=x[:-1]+bytes([x[-1]^1])
                    reject(lambda:cv.read(kind,approved,q,bad))
            report[kind+'-'+name]=dict(requests=len(q),returned=sum(map(len,truth)),roots=len(packet[-1]),proof_bytes=len(wire),
                                      context_bytes=len(ctx),exact_raw_pins=len({x[0 if kind=='raw' else 1] for x in q}))
    for pos in range(a.end+1):
        size=sum(p<pos for _,p,_ in c.rows)
        band=next(b for b in c.bands if b.first<=pos<=b.size)
        assert band.hidden<=exact_height(size) and band.count>=size
    out=dict(signed_size=s.sources['ordinary'][2],real_raw_sizes_checked=a.end+1,
             receipt=sha256(receipt).hexdigest(),workloads=report)
    (home/'source-queries.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    return out


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove','verify'))
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--authority',choices=('existing','raw','native','relative'),default='existing')
    p.add_argument('--threads',type=int,default=10)
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    a=p.parse_args()
    print(json.dumps({'prepare':prepare,'execute':execute,'prove':execute,'verify':verify}[a.action](a),sort_keys=True))
