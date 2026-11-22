"""Read and authenticate a 49,152-row real Go history with different missing and stale cache rows."""

import argparse,json
from hashlib import sha256
from pathlib import Path
from random import Random
from time import perf_counter
from bench_temporal_native_source import inputs
from check_shared_window_genesis import config
from check_public_repair_service import wire,unwire
import external_prefix_caps as caps
from historical_blob_files import publish,Stored
from prefix_moment_archive import ROOT
from public_repair_service import original_replay,sheet_wire
from shared_window_service import read_questions
import shared_window_codec as codec
import shared_window_genesis as genesis
from licensed_record_projection import encode_positions
from packed_digit_runs import require
from universal_row_repair import BlobSheets,symbols


def run(a):
    trust_store,trust,_,wasm,reader,go=config('go');home=ROOT/'large-public';home.mkdir(parents=True,exist_ok=True)
    dates,input_file,request,gold=inputs('large',a.role,'archive')
    n=dates[-1];q=read_questions(codec.decode(request.read_bytes()))
    if a.action=='verify':
        from public_repair_receiver import read
        source=(home/(a.role+'.public')).read_bytes();known=(home/(str(a.client)+'.cache')).read_bytes()
        t=perf_counter();ans=read('go',a.role,request.read_bytes(),source,known,dates,errors=1);seconds=perf_counter()-t
        digest=caps.encode([sha256(caps.encode(v)).digest() for v in ans])
        assert digest==gold.read_bytes()
        case=json.loads((home/'family.json').read_bytes())
        extra=dict(asks=len(q),returned=sum(map(len,ans)),public_bytes=len(source),common_sha256=sha256(source).hexdigest(),
                   answer_digest=sha256(digest).hexdigest(),cache_file_bytes=len(known),known_missing=case['pairs'][a.client][0],
                   unknown_stale=case['pairs'][a.client][1],native_historic_pins=len({v[0] for v in q}),
                   raw_pins=len({v[1] for v in q}),seconds=seconds)
        (home/(a.role+'-'+str(a.client)+'.json')).write_text(json.dumps(extra,sort_keys=True,indent=2)+'\n')
        return extra
    ev,rows,_=genesis.unpack(input_file.read_bytes(),n)
    labels=caps.decode(Path('tmp/go-scaled-direct-2026-11-22/native-labels.cbor').read_bytes())
    first=None
    for v in q:
        hits=[p for p in range(v[4],v[5]) if v[3] in labels[p]]
        if hits:first=hits[-1] if v[6] else hits[0];break
    require(first is not None,'missing affirmative control query')
    rng=Random(91381);ids=rng.sample([i for i in range(n) if i!=first],5)
    pairs=[(first,ids[0]),tuple(ids[1:3]),tuple(ids[3:5])]
    count=max(sum(len(symbols(rows[i])) for i in pair) for pair in pairs)
    if not (home/'blob-store/current').exists():
        begin=perf_counter();store=BlobSheets(None);start=0
        for end in dates:store.add(rows[start:end]);start=end
        packed=publish(store,home/'blob-store')
        report=dict(records=n,field_words=store.offsets[-1],original_bytes=sum(map(len,rows)),build_seconds=perf_counter()-begin,
                    numerically_stored_words=sum(x.words for x in [*store.tags,store.data]),published_file_bytes=sum(f.stat().st_size for f in packed.iterdir()))
        (home/'archive.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    with Stored(home/'blob-store') as archived:
        sheet=sheet_wire(n,archived.sheet(n,location=3,lanes=5,payload=count))
        envelope=wire([b'HRpull01','raw',a.role,b'',ev,list(dates),sheet])
        (home/(a.role+'.public')).write_bytes(envelope)
        (home/'calendar').write_bytes(caps.encode(list(dates)))
        old=archived.sheet(128,location=3,lanes=5,payload=min(30,archived.offset(128)))
        assert len(old['payload'])==min(30,archived.offset(128))
    (home/'family.json').write_text(json.dumps(dict(pairs=pairs,common_payload=count),sort_keys=True)+'\n')
    for i,(missing,stale) in enumerate(pairs):
        keep=[j for j in range(n) if j!=missing]
        vals=[rows[j] if j!=stale else rows[(j+1)%n] for j in keep]
        (home/(str(i)+'.cache')).write_bytes(caps.encode([b'HRcache1',n,encode_positions(n,keep),vals]))
    return dict(public_bytes=len(envelope),payload=count,scheme_sha256=sha256(envelope).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=('prepare','verify'));p.add_argument('role',choices=('ordinary','grouped'))
    p.add_argument('--client',type=int,choices=range(3),default=0);print(json.dumps(run(p.parse_args())))
