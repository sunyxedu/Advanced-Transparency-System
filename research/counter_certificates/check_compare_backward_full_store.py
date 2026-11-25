"""Read every compared historical proof again using only fully materialized local Merkle digests."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import sys
from time import process_time,perf_counter
from types import SimpleNamespace

from backward_radix_service import Archive,State
from backward_radix_joint import make as tight
from compare_backward_full_store import Complete
from compare_backward_joint import Data,batch_read
from compare_backward_workload import AREA
from check_version_page_service import load
from external_prefix_caps import encode,decode
from packed_digit_runs import require


def run(case):
    d=AREA/case;d.mkdir(exist_ok=True,parents=True)
    _,dates,rows,raw,posts,_,_=load(case)
    qs=decode((d/'schedule').read_bytes());scopes=decode((d/f'compile-{len(dates)}.scopes').read_bytes())
    frames=[defaultdict(list) for _ in dates]
    for k,ps in posts.items():
        for p in ps:frames[bisect_left(dates,p+1)][k].append(p)
    archive=Archive(1,capture=True)
    for i,frame in enumerate(frames):
        root=archive.publish(dates[i],frame)
        require((root.seq,root.root)==(scopes[i][2],scopes[i][3]),'wrong independent original layout')
    direct=Data(archive,materialized=False)
    produced=[];smaller=[]
    for q in qs:
        keys=[k for k,l,h,_ in q[4] if l<h]
        produced.append(direct.proof(q[1],keys) if keys else None)
        smaller.append(tight(archive,q[1],keys) if keys else None)
    start=process_time()
    complete=Complete(d,archive,create=True);complete.close()
    build=process_time()-start
    # The retrieval arm discards every historic pointer array, the cached pointer feed and the live table.
    archive.tables=None
    archive.writer.tables.clear();del direct
    metadata=80*len(archive.bank)
    del archive
    result=[]
    with closing(Complete(d,None,create=False)) as store:
        restored=SimpleNamespace(cuts=store.cuts,bank=store.rows,ids=store.ids,births=store.births,
            writer=SimpleNamespace(profile=store.profile),bodies=[State(*fields) for fields in store.bodies])
        for i,q in enumerate(qs):
            e=q[1];keys=[k for k,l,h,_ in q[4] if l<h]
            if not keys:continue
            store.reads=store.reverse_reads=0;start=process_time()
            proof=store.prove(e,keys);seconds=process_time()-start
            require(encode(proof)==encode(produced[i]),'full local hash cache did not reproduce the same native union proof')
            require(set(batch_read(scopes[e-1][2],scopes[e-1][3],keys,1,proof,'native'))==set(keys),'invalid materialized witness')
            result.append([i,store.reads,seconds,len(encode(proof)),store.reverse_reads])
            real=tight(restored,e,keys,store.cell_addresses)
            require(encode(real)==encode(smaller[i]),'fully restored cell hashes changed tight backward proof bytes')
    files={p:(d/p).stat().st_size for p in ('full-merkle.words','full-merkle.offsets','full-digest-order','full-row-metadata',
                                                'full-row-bodies.cbor','full-issuance.cbor')}
    require(files['full-row-metadata']==metadata,'wrong persisted semantic metadata')
    info=dict(case=case,whole_materialized_merkle_bytes=files['full-merkle.words'],physical_files=files,
              construction_cpu_s=build,distinct_old_batches=len(result),provider_fresh_hashes_per_standard_union=0,
              tight_proofs_cross_checked_from_same_physical_cells=len(result),
              tight_reference_recomputes_from_recovered_cell_digests=True,original_raw_and_posting_files_external=True,
              queries=result,physical_bytes=sum(files.values()))
    (d/'fully-materialized.json').write_text(json.dumps(info,indent=2)+'\n')
    print(case,len(result),files['full-merkle.words'],sum(files.values()),flush=True)


if __name__=='__main__':run(sys.argv[1])
