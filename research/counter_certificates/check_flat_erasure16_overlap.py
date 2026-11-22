"""Isolate payload packing by giving both flat Goldilocks and GF16 stripes exactly the same length/leaf side code."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import licensed_record_projection as licensed
from public_repair_service import field_bytes, field_words, sheet_wire, unwire, wire
import striped_erasure16 as gf
from universal_row_repair import BlobSheets, RepairStore, decoded_bytes, encode_names, symbols


def compare(case, end, root, prior):
    s=obtain(case,end)
    q=questions(s,'ordinary',False)
    base=licensed.Workload(s,q)
    done=json.loads((root/case/'verified.json').read_text())
    holes=[set(p) for p in done['lost']]
    n=done['raw_records']
    assert n==len(s.raw) and done['kept_semantic_substitutions']==0
    hashes=[TreeHash.leaf(v) for v in s.raw]
    labels=[encode_names(v) for v in s.labels]
    result={}
    for mode,rows in [('raw',list(s.raw)),('semantic',labels)]:
        is_sem=mode=='semantic'
        lengths=[len(v) for v in rows]
        counts=[len(symbols(v)) for v in rows]
        cap=sum(sorted(counts,reverse=True)[:2])
        store=RepairStore(max(2,cap)) if is_sem else BlobSheets(max(2,cap))
        if is_sem:store.append(hashes,s.labels)
        else:store.add(rows)
        cert=s.receipts['ordinary'].read_bytes() if is_sem else b''
        def enclosed(sheet):
            return wire([b'HRpull01',mode,'ordinary',cert,base.evidence,base.ends,sheet])
        controls={}
        for family,degree in [('observed_stripes',max(sum(counts[i] for i in h) for h in holes)),('any_two',cap)]:
            encoded=(root/case/(mode+'-'+family+'.sheet')).read_bytes()
            _,source_size,(limbs,length_parity,_),raw_parity=caps.decode(encoded)
            assert source_size==n
            if is_sem:
                old=store.publish(n,erasures=2,errors=0,lanes=1,payload=degree,raw=2)
            else:
                old=store.sheet(n,location=2,lanes=1,payload=degree)
            original=sheet_wire(n,old)
            if family=='observed_stripes':
                assert original==unwire((prior/(case+str(n))/'ordinary'/(mode+'.public')).read_bytes())[-1]
            flat=caps.encode([b'RS64mix1',n,[limbs,length_parity,field_bytes(old['payload'])],raw_parity])
            (root/case/(mode+'-'+family+'-matched-flat.public')).write_bytes(enclosed(flat))
            _,_,(packed_limbs,packed_lengths,packed_payload),actual_hash_parity=caps.decode(flat)
            width=2*packed_limbs
            for i,h in enumerate(holes):
                real=gf.restore([None if p in h else l.to_bytes(width,'little') for p,l in enumerate(lengths)],
                                [width]*n,packed_lengths)
                restored_length=[int.from_bytes(v,'little') for v in real]
                values,stats=decoded_bytes([b'' if p in h else row for p,row in enumerate(rows)],h,0,[],
                                            field_words(packed_payload),known_lengths=restored_length)
                assert values==rows and stats['payload_words']==sum(counts[p] for p in h)
                if is_sem:
                    missing=set(done['raw_hash_holes'][i])
                    assert gf.restore([None if p in missing else h for p,h in enumerate(hashes)],
                                      [32]*n,actual_hash_parity)==hashes
            stripes=done['report'][mode]['layouts'][family]
            controls[family]=dict(gf16_stripe_payload_bytes=stripes['encoded_payload_symbol_bytes'],
                flat64_payload_bytes=8*degree, gf16_sheet_bytes=len(encoded),flat64_matched_sheet_bytes=len(flat),
                native_full_moment_sheet_bytes=len(original), gf16_full_bytes=len(enclosed(encoded)),
                flat64_matched_full_bytes=len(enclosed(flat)), native_full_moment_full_bytes=len(enclosed(original)),
                checked=len(holes), flat_sha256=sha256(flat).hexdigest())
        result[mode]=controls
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=('go','sabre'))
    parser.add_argument('--folder',type=Path,default=Path('tmp/striped-original-repair-2026-11-22'))
    parser.add_argument('--prior',type=Path,default=Path('tmp/public-repair-sheets-2026-11-22'))
    args=parser.parse_args()
    data=compare(args.case,144 if args.case=='go' else 464,args.folder,args.prior)
    (args.folder/args.case/'flat-verified.json').write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
    print(json.dumps(data,sort_keys=True))
