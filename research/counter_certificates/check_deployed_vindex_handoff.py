"""Compare two separately captured genuine GopherWatch dates with both public consistency proofs."""

from copy import deepcopy
from hashlib import sha256
from itertools import product
import json
from time import sleep

import requests

from check_vindex_cold_windows import COLD, DEPLOY, encode, isolated, methods, unpack
from packed_digit_runs import require
from vindex_cold_public import PUBLIC, build, compact, get_snapshot, links, make_joint
from vindex_numeric_windows import Window


def compare():
    target=COLD/'go'; base=json.loads((target/'final.json').read_bytes());args=json.loads((target/'queries.json').read_bytes()); binary=build(DEPLOY)
    current=unpack((target/'gopherwatch.packet').read_bytes()); _,sig,first,bodies,words=current
    requests_=list(map(lambda r:Window(*r),args['requests']));keys=sorted({w.key for w in requests_ if w.lo<w.hi});end=args['dates'][-1];root=first[2]
    old,first_report=get_snapshot(DEPLOY/'cohort-a',keys,end,root,binary)
    if not (DEPLOY/'cohort-b'/'verified').exists():
        for _ in range(60):
            response=requests.get(PUBLIC+'outputlog/checkpoint',timeout=10);response.raise_for_status()
            if int(response.content.splitlines()[1])>first_report['Output']:break
            sleep(15)
        else:raise RuntimeError('waiting for a distinct official VIndex checkpoint')
    newer,second_report=get_snapshot(DEPLOY/'cohort-b',keys,end,root,binary)
    require(first_report['Output']<second_report['Output'] and first_report['Input']<second_report['Input'],'need successive authentic public states')
    tapes=[compact(old,first_report,root),compact(newer,second_report,root)];archive=DEPLOY/'links.cbor'
    from external_prefix_caps import decode
    both=links(binary,[t[0] for t in tapes],decode(archive.read_bytes()) if archive.exists() else None)
    archive.write_bytes(encode(both));raw=methods(encode([sig,bodies,words]),True)
    sizes={};frames={};golden=base['original_output']
    for assignment in product((0,1),repeat=len(keys)):
        name=''.join(map(str,assignment));ev=make_joint(tapes,assignment,both);mode='gopherwatch-two-dates'
        combined=b'C'+methods(encode([mode,sig,ev,bodies,words]),True)
        split=b'S'+encode([methods(encode([mode,ev]),True),raw]);frame=min((combined,split),key=len)
        require(isolated('go',frame,target,target/'queries.json')==golden,'genuine public lookup returned different historical raw bytes')
        sizes[name]=dict(bytes=len(frame),whole=len(combined),split=len(split),original_index_uncompressed=len(encode(ev)),raw_records=len(bodies),
                         physical_public_heads=len(set(assignment)),consistency_hashes=[len(x) for x in both] if len(set(assignment))==2 else [])
        frames[name]=frame
    old_only='0'*len(keys);new_only='1'*len(keys);mixed=min((k for k in sizes if k!=old_only and k!=new_only),key=lambda k:sizes[k]['bytes'])
    best=min(sizes,key=lambda k:sizes[k]['bytes'])
    for k in {old_only,new_only,mixed,best}:(DEPLOY/('public-'+k+'.packet')).write_bytes(frames[k])
    old_storage=len(methods(encode([keys,tapes[0][0],tapes[0][1]]),True))
    # Each negative starts from the same accepted mixed packet and changes
    # just one authenticated boundary. The fresh receiver has no source DB.
    negatives = 0
    for part in ('official_output', 'deployed_postings', 'dated_raw_consistency', 'raw_body', 'original_signer'):
        bad = deepcopy(unpack(frames[mixed]))
        ev = bad[2]
        if part == 'official_output':
            ev[1][0][0] = ev[1][0][0][:-9]
        elif part == 'deployed_postings':
            i = next(i for i,(value,_) in enumerate(ev[2]) if value)
            value = ev[2][i][0]; ev[2][i][0] = bytes([value[0]^1])+value[1:]
        elif part == 'dated_raw_consistency':
            ev[5][1][0] = bytes(32)
        elif part == 'raw_body':
            bad[3][0] = bad[3][0]+b'x'
        else:
            bad[1][0] = bad[1][0][:-9]
        try:
            isolated('go',b'CN'+encode(bad),target,target/'queries.json')
        except ValueError:
            negatives += 1
        else:
            raise ValueError('corrupted public source was accepted: '+part)
    results=dict(keys=keys,views=[(v['Output'],v['Input']) for v in [first_report,second_report]],index_hashes=[v['OutputRoot'] for v in [first_report,second_report]],
                 original_consistency_old_to_new=[len(v) for v in both],earlier_archived_actual_json_bytes=sum((DEPLOY/'cohort-a'/sha256(k.encode()).hexdigest()).stat().st_size for k in keys),
                 earlier_compact_archive_for_four_known_keys=old_storage,early=old_only,late=new_only,cheapest_mixed=mixed,best=best,
                 complete_fresh_choices=sizes,rejected=negatives,matched=golden)
    (DEPLOY/'cold-comparison.json').write_text(json.dumps(results,indent=2)+'\n');print('public real',results['views'],{k:sizes[v]['bytes'] for k,v in [('early',old_only),('late',new_only),('mixed',mixed),('best',best)]},flush=True)


if __name__=='__main__':compare()
