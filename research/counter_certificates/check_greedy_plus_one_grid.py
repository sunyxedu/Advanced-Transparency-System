"""Apply the exact equal-height local control to the published two-name hard grids."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

from catalog_splice_height import refine_height
from certify_catalog_height_price import backward
from check_posting_entropy_bounds import grid, intern
from ordered_catalog_receipt import digest, merge_packet, verify_merge
from ordered_catalog_splice import assemble, coarsest, leaf
from packed_digit_runs import require


def measure(h):
    tags=grid(h)
    peaks=[]; spans=Counter(); extra=Counter(); seen=set(); issued=set()
    calls=0; max_slack=0
    for pos,k in enumerate(tags):
        v=leaf(k,pos,sha256(pos.to_bytes(8,'big')).digest())
        while peaks and peaks[-1].head.n==v.head.n:
            a=peaks.pop(); width=a.head.n+v.head.n; cap=(width-1).bit_length()+1
            base=coarsest(a,v); cut=refine_height(base,cap); split=len(cut)-len(base)
            maximum=assemble([node for _,node in cut])
            receipt=merge_packet(a,v,cut)
            require(verify_merge([digest(a),digest(v)],receipt,result=digest(maximum),height=cap)[1]==len(cut),
                    'original two-source grid proof failed')
            if split:
                require(backward(base,cap,split-1)<0,'unnecessary local grid expansion')
            extra[split]+=1
            calls+=len(cut)-1
            max_slack=max(max_slack,maximum.head.height-(width-1).bit_length())
            intern(maximum,seen)
            if spans[width]%2==0 or width==len(tags):
                intern(maximum,issued)
            spans[width]+=1
            v=maximum
        peaks.append(v)
    return dict(h=h,n=len(tags),all_nodes=len(seen),issued_nodes=len(issued),new_connectors=calls,
                refinement_histogram=extra,voluntary=sum(k*v for k,v in extra.items()),max_slack=max_slack)


if __name__=='__main__':
    folder=Path('tmp/local-one-height-2026-11-25')
    folder.mkdir(parents=True,exist_ok=True)
    for h in map(int,sys.argv[1:] or [10,12]):
        result=measure(h)
        (folder/f'grid-{h}.json').write_text(json.dumps(result,indent=2)+'\n')
        print(json.dumps(result),flush=True)
