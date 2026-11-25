"""Audit the true total and leaf SHA counters against a fresh provider without altering historical CPU samples."""

import json
from pathlib import Path
from subprocess import run
import sys
from tempfile import TemporaryDirectory

from bench_backward_radix_store import HERE
from bench_native_point_cache_gain import OUT,BASE,FULL
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def check(case):
    name=FULL[case];base=BASE/name;dest=OUT/name
    pins=decode((base/'mpt-pins').read_bytes());qs=decode((base/'reference').read_bytes())[0]
    schedule=[[*q,pins[q[1]]] for q in qs]
    verified={}
    for label in ('repair8-paired','repair8-discount-paired'):
        report=dest/(label+'.json');data=json.loads(report.read_bytes())
        for mode,row in data['medians'].items():
            if mode not in verified:
                with TemporaryDirectory() as name:
                    p=Path(name);(p/'input').write_bytes(encode(schedule))
                    r=run([sys.executable,HERE,'native-serve',(dest/('cut-'+mode+'-repair8')).resolve(),p/'input',p],
                          capture_output=True,check=True,cwd=p)
                    all_rows=json.loads((p/'server.json').read_bytes())['packets']
                    verified[mode]={k:sum(x[k] for x in all_rows) for k in
                                    ('native_added_branches','native_added_leaves','native_total_map_hashes')}
            counts=verified[mode]
            for stats in [row,*data['samples'][mode]]:
                total=stats['native_total_map_hashes'] if data.get('counter_format')==2 else stats['native_added_branches']
                require((total,stats['native_added_leaves'])==(counts['native_total_map_hashes'],counts['native_added_leaves'])
                        and (counts['native_added_branches']+counts['native_added_leaves']==total),
                        "a fresh original proof has a different true SHA count")
                stats.update(counts)
        data['counter_format']=2
        data['independent_hash_counter_recheck']=True
        save_report(report,data)
    print(case,{m:v['native_total_map_hashes'] for m,v in verified.items()},flush=True)


if __name__=='__main__':check(sys.argv[1])
