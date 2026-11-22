"""Compare identical original answered windows and the complete compressed incremental-source envelope."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from alphabetic_source import compact_claim
from check_extended_source_queries import questions
from check_extension_crossover import brotli_bytes
import check_shared_window_service as original
from check_sorted_edit_source import load
import external_prefix_caps as caps
import flat_sorted_source as flat
import shared_window_codec as codec
import snapshot_window_service as native
from snapshot_hash_archive import Archive
import sorted_edit_source as incremental


def run(case,end,job,root):
    source=load(case,end)
    archive=Archive()
    m=flat.Material(source,archive)
    dest=root/case/str(end)/job
    receipt=(dest/'receipt').read_bytes()
    declared=json.loads((dest/'job.json').read_bytes())
    material=Path('tmp/native-source-crossover-2026-11-22')/case/str(end)
    baseline=next(material.glob('results-flat-original-range.json'),material/'results-flat-range.json')
    old=json.loads(baseline.read_bytes())
    report={}
    for kind in ('ordinary','grouped'):
        for many in (False,True):
            q=questions(source,kind,many)
            truth=original.wanted(source,q)
            expected=sha256(caps.encode(truth)).hexdigest()
            name='complete_popular' if many else 'rare_latest_and_absence'
            recorded=old['profiles'][kind][name]
            assert recorded['expected_sha256']==expected
            prefix=compact_claim(kind,source.sources[kind],q)
            body,_=native.build(source,m,archive,kind,q,compact_proof=True)
            wire=[b'EBcold01',receipt,caps.encode(source.signature),[prefix,body]]
            normal,_=codec.encode(wire)
            br=b'QXbr'+brotli_bytes(caps.encode(wire),compress=True)
            cost={}
            for tag,packed in [('sw',normal),('br11',br)]:
                decoded=caps.decode(brotli_bytes(packed[4:],compress=False)) if tag=='br11' else codec.decode(packed)
                assert decoded[0]==b'EBcold01'
                prior,lookup=decoded[3]
                ctx=caps.encode([decoded[1],prior,caps.decode(decoded[2])])
                start=perf_counter()
                result=incremental.cold(kind,source.trust,declared['base_image'],declared['image'],source.images[kind],source.host,
                                         source.notes,q,ctx,lookup)
                assert list(result)==list(truth)
                cost[tag]=dict(bytes=len(packed),hash=sha256(packed).hexdigest(),stock_and_read_seconds=perf_counter()-start)
                (dest/(kind+'-'+name+'.'+tag)).write_bytes(packed)
            comparators={}
            for arm,v in recorded['matched'].items():
                if 'response_bytes' in v:
                    comparators[arm]=v['response_bytes']
                elif arm=='original_genesis':
                    comparators[arm]=min(v['sw']['bytes'],v['br11']['bytes'])
            report[kind+'-'+name]=dict(queries=len(q),returned=sum(map(len,truth)),actual=cost,
                                        before=sorted(comparators.items(),key=lambda v:v[1]),answers=expected)
    (dest/'cold-comparison.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return {k:min(v['actual'][a]['bytes'] for a in v['actual']) for k,v in report.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case')
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(run(a.case,a.end,a.job,a.root)))
