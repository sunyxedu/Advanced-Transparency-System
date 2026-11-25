"""Full first-reader controls with shared raw source and original historical membership, no pre-held derived roots."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
from time import perf_counter

from compare_backward_origin import answer_hash,check_input,structures
from compare_backward_service import unpack,receive
from compare_backward_windows import raw_part
from compare_backward_workload import AREA,compress,decompress
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def make(case):
    d=AREA/case
    qs=decode((d/'schedule').read_bytes());srcs=json.loads((d/'source.json').read_bytes())
    e=srcs[-1]['epoch'];qindex=next(i for i,q in enumerate(qs) if q[0]=='mixed' and q[1]==e)
    ask=qs[qindex];source=decompress((d/f'source-{e}').read_bytes())
    supported=[]
    for arm in ('rd','hyp','vi','fq','avl'):
        semantic,_=unpack((d/'packets'/f'{qindex}.{arm}').read_bytes())
        supported.append(semantic)
    docs={}
    for arm,semantic in [('direct',None),*((v[0],v) for v in supported)]:
        # No raw rows, ranks, match-lists or RFC nodes repeated: the verified source can reconstruct the entire raw layer.
        blob,codec=compress([b'RDfull1',source,ask,[] if semantic is None else [semantic]],major=True)
        decoded=decompress(blob)
        require(decoded[0]==b'RDfull1' and decoded[1]==source and decoded[2]==ask and
                decoded[3]==([] if semantic is None else [semantic]),'wrong whole-transferred frame')
        docs[arm]=dict(bytes=len(blob),codec=codec,sha256=sha256(blob).hexdigest())
    total,codec=compress([b'RDfull1',source,ask,supported],major=True)
    (d/'full.bundle').write_bytes(total)
    return docs


def run(config,packet):
    tag,source,q,menus=decompress(Path(packet).read_bytes());require(tag==b'RDfull1','bad complete source or query')
    cfg=decode(Path(config).read_bytes());native,labels,signed,source_s=check_input(cfg,source)
    dates,t,rows,*_=source
    require(q[2]==t and native.root()==q[3] and dates[q[1]-1]==t,'wrong raw epoch')
    ps=defaultdict(list)
    for p,names in enumerate(labels):
        for k in set(names):ps[k].append(p)
    answers=[]
    for key,lo,hi,last in q[4]:
        ids=ps.get(key,());sub=list(ids[bisect_left(ids,lo):bisect_left(ids,hi)])
        answers.append(sub[-1:] if last else sub)
    oracle=[[(p,rows[p]) for p in seen] for seen in answers]
    gold=answer_hash(oracle)
    costs={}
    if menus:
        start=perf_counter();ctx=structures(dates[:q[1]],rows,labels,native,full=False);compile_s=perf_counter()-start
        common=raw_part(native,rows,t,answers)
        for semantic in menus:
            blob,_=compress([semantic,common])
            begin=perf_counter()
            result=receive(ctx.scope[-1],q,blob)
            require(result==oracle and answer_hash(result)==gold,'complete raw origin and derived historical answer disagree')
            costs[semantic[0]]=perf_counter()-begin
    else:compile_s=0.0
    return dict(signed_size=signed,from_genesis_rows=t,original_body_bytes=sum(map(len,rows)),
                answer_raw_records=sum(map(len,answers)),signed_orig_answer_sha256=gold,source_and_wasm_s=source_s,
                all_indexes_compile_s=compile_s,validated_original_query_by_role=costs)


if __name__=='__main__':
    out=run(*sys.argv[1:])
    print(json.dumps(out),flush=True)
