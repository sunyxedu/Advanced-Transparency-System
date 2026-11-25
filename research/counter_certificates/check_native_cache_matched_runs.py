"""Interleave byte-identical native pipelines; only the purchased cache positions differ."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from subprocess import run
import sys
from tempfile import TemporaryDirectory

from bench_backward_radix_store import HERE,native_verify
from bench_native_point_cache_gain import OUT,BASE,FULL
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def check(case,arm,core,rounds,discount=False):
    folder=OUT/FULL[case];old=BASE/FULL[case]
    plan,_,gold,*_=decode((old/'reference').read_bytes())
    pins=decode((old/'mpt-pins').read_bytes())
    schedule=[[ *q,pins[q[1]]] for q in plan]
    modes=['k1-unit-largest','k1-unit-first','k1-unit','k8-posting']
    if discount:modes=['k1-unit-largest','k1-unit-first','k1-discount']
    controls={m:folder/('cut-'+m+'-'+arm) for m in modes}
    amounts=[sum(f.stat().st_size for f in d.iterdir()) for d in controls.values()]
    if discount:require(amounts[0]==amounts[1] and amounts[2]<=amounts[0],"incorrect smaller native archive")
    else:require(len(set(amounts))==1,"historical native byte limit was not equal")
    runs={m:[] for m in modes};reference=[]
    with TemporaryDirectory() as temp:
        base=Path(temp);qs=base/'query';qs.write_bytes(encode(schedule))
        rng=Random(53119);modes=list(modes)
        for rep in range(rounds):
            rng.shuffle(modes)
            for mode in modes:
                dest=base/(str(rep)+mode);dest.mkdir()
                r=run(['taskset','-c',str(core),sys.executable,HERE,'native-serve',controls[mode].resolve(),qs,dest],
                      cwd=base,capture_output=True)
                require(r.returncode==0,r.stderr.decode()[-400:])
                results=json.loads((dest/'server.json').read_bytes())['packets']
                digest=[]
                for i,(_,e,n,pin,names) in enumerate(plan):
                    encoded=(dest/str(i)).read_bytes()
                    digest.append(sha256(encoded).digest())
                    if not reference:
                        answer=native_verify(pins[e],n,pin,names,decode(encoded))
                        fingerprint=sha256(encode([[[p,sha256(body).digest()] for p,body in v] for v in answer])).digest()
                        require(fingerprint==gold[i],"different original signed native result")
                    (dest/str(i)).unlink()
                if reference:require(reference==digest,"output changed when native cache choices changed")
                else:reference=digest
                counts={k:sum(p[k] for p in results) for k in ('cpu_s','wall_s','pages4096','native_added_branches',
                                                                  'native_added_leaves','native_total_map_hashes','native_map_compression_blocks')}
                runs[mode].append(counts)
    result={m:{k:median(s[k] for s in rs) for k in rs[0]} for m,rs in runs.items()}
    save_report(folder/(arm+('-discount-paired.json' if discount else '-paired.json')),dict(counter_format=2,case=case,price=amounts[0],by_mode_bytes=dict(zip(controls,amounts,strict=True)),core=core,rounds=rounds,
                original_complete_windows=sum(map(lambda q:len(q[4]),plan)),identical_packet_sha=sha256(b''.join(reference)).hexdigest(),
                medians=result,samples=runs))
    print(case,arm,amounts[0],[(m,round(r['cpu_s'],3),r['native_added_branches']+r['native_added_leaves'])
                                for m,r in result.items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--arm',default='repair8');p.add_argument('--core',type=int,required=True)
    p.add_argument('--rounds',type=int,default=5);p.add_argument('--discount',action='store_true');a=p.parse_args();check(a.case,a.arm,a.core,a.rounds,a.discount)
