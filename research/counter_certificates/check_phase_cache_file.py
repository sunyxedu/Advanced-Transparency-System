"""Read complete old-key windows from detached phase files and recheck every original signed source role."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_sorted_edit_edges import config
import check_shared_window_service as original
import external_prefix_caps as caps
import historical_layout_source as binding
from phase_cache_file import compact,restore
from phase_range_cache_receiver import export
import shared_window_codec as codec
import snapshot_window_service as native
from snapshot_hash_archive import read


def run(a):
    s,m,old=config(a)
    ends=[cut.size for cut in m.cuts[1:]]
    dest=a.root/'phase-files';dest.mkdir(parents=True,exist_ok=True)
    results={}
    for name,step,barrier in [('full',1,12),('two',2,12),('four',4,12),('eight',8,16)]:
        source,all_old=export(ends,m.records,step,barrier,save_top=True)
        wire=compact(source,s.raw)
        f=dest/(a.case+'-'+name+'.archive')
        f.write_bytes(wire)
        now=perf_counter()
        db=restore(f.read_bytes(),s.raw,sha256(wire).digest())
        elapsed=perf_counter()-now
        mat=binding.Material(m,db)
        assert [(h.size,h.count,h.digest) for h in db.heads]==[(h.size,h.count,h.digest) for h in all_old.heads]
        qs_test=cost=0
        rng=Random(489)
        keys=sorted(old.terms)
        for t,head in enumerate(db.heads):
            q=[]
            for _ in range(3):
                k=rng.choice(keys)[0]
                lo,hi=sorted((rng.randint(0,head.size),rng.randint(0,head.size)))
                q.append((k,lo,hi,bool(rng.randint(0,1))))
            snap=db.snapshot(t)
            payload=snap.prove(q,s.raw)
            assert payload==all_old.snapshot(t).prove(q,s.raw) and len(read(head,q,payload))==len(q)
            qs_test+=len(q);cost+=snap.hashes
        checks={}
        if a.case!='large':
            folder=a.root/a.case/str(a.end)/'digest'
            job=json.loads((folder/'job.json').read_bytes())
            cert=(folder/'receipt').read_bytes()
            for kind in ('ordinary','grouped'):
                q=questions(s,kind,False)
                packet,_=codec.encode(native.build(s,mat,db,kind,q)[0])
                ctx=caps.encode([cert,compact_claim(kind,s.sources[kind],q),s.signature])
                ans,_=binding.cold(kind,s.trust,job['image'],bytes.fromhex(job['base_image']),s.images[kind],
                                   s.host,s.notes,q,ctx,codec.decode(packet))
                assert list(ans)==list(original.wanted(s,q))
                checks[kind]=dict(requests=len(q),packet=len(packet),query_sha=sha256(packet).hexdigest())
        results[name]=dict(file_bytes=len(wire),pool_bytes=len(wire)-16-int.from_bytes(wire[8:16],'big'),
                           catalog_cells=len(db.saved),typed_cbor_bytes=len(source),epochs=len(ends),
                           checks=qs_test,cold_joins=cost,restore_seconds=elapsed,sha256=sha256(wire).hexdigest(),source=checks)
    (dest/(a.case+'.json')).write_text(json.dumps(results,sort_keys=True,indent=2)+'\n')
    return results


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    args=p.parse_args()
    print(json.dumps(run(args),sort_keys=True))
