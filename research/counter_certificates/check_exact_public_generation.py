"""Replace every moment table of the large signed-log repair response by exact issued-calendar archives."""

from hashlib import sha256
from pathlib import Path
from time import perf_counter
import json
from bench_temporal_native_source import inputs
from historical_blob_files import Stored
from masked_prefix_archive import OptimalArchive
from packed_masked_prefix import PackedOptimal,save
from prefix_moment_archive import ROOT
from public_repair_service import sheet_wire,unwire
from universal_row_repair import symbols


def run():
    home=ROOT/'large-public';dates,_,_,_=inputs('large','ordinary','archive')
    family=json.loads((home/'family.json').read_bytes());max_payload=family['common_payload']
    result={};start=perf_counter()
    with Stored(home/'blob-store') as current:
        for name,cap,source,cuts in [(f'tag{i}',3,a,dates) for i,a in enumerate(current.tags)]+[
                ('payload',max_payload,current.data,[current.offset(n) for n in dates])]:
            # Empty original outputs can map multiple issue sizes to the same payload prefix.
            stamps=sorted(set(t for t in cuts if t))
            raw=source.read(0,source.n);new=OptimalArchive(raw,stamps,list(range(1,cap+1)))
            f=home/('exact-'+name);save(new,f)
            result[name]=dict(values=new.field_words,timestamp_words=new.field_words,raw_words=len(raw),file_bytes=f.stat().st_size)
            with PackedOptimal(f) as check:
                for t in [*cuts[::19],cuts[-1]]:
                    for r in {1,cap}:
                        v,fees=check.prefix(t,r)
                        assert v==source.prefix(t,r)[0] and fees['raw_cells']<=r
        n=dates[-1];h=current.offset(n)
    sheet={}
    tags=[]
    for i in range(5):
        with PackedOptimal(home/('exact-tag'+str(i))) as store:tags.append(list(store.prefix(n,3)[0]))
    with PackedOptimal(home/'exact-payload') as store:sheet=dict(tags=tags,payload=list(store.prefix(h,max_payload)[0]))
    exact=sheet_wire(n,sheet)
    for kind in ('ordinary','grouped'):
        assert unwire((home/(kind+'.public')).read_bytes())[-1]==exact
    out=dict(archives=result,exact_public_sheet_sha256=sha256(exact).hexdigest(),seconds=perf_counter()-start,
             degree=3,erasure_payload_words=max_payload,source_size=n)
    (home/'exact-generations.json').write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
    return out


if __name__=='__main__':print(run()['exact_public_sheet_sha256'])
