"""Compare static age-deadline codes with the same original queries and verified answer digests."""

import argparse,json
from hashlib import sha256
from pathlib import Path
from types import MethodType

from check_alphabetic_menu_large import sha_meter
from check_run_large_queries import distinct_routes
from check_shared_window_service import Original128
import external_prefix_caps as caps
from flat_sorted_source import Material
from measure_run_source_controls import large_source
from shared_window_service import read_questions
import shared_window_codec as codec
from snapshot_hash_archive import Archive
from validity_history import History
from validity_code_lengths import Weighted
import validity_source as source


def run(out):
    s=large_source();s.postings=MethodType(Original128.postings,s)
    old=Archive();m=Material(s,old)
    dated=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)])
    prices={}
    for extra in (0,1,2):
        table=Weighted(dated,len(s.raw),extra)
        state=source.Approved(m.cuts[-1],s.sources['ordinary'],len(table.objects),table.layout,table.root)
        for name in ('certified-128-dense','previous-210','mixed-256','tip-single'):
            d=Path('tmp/go-scaled-direct-2026-11-22')/name
            q=read_questions(codec.decode((d/'request').read_bytes()))
            packet=source.build(s,m,table,'ordinary',q,compact=True);wire,_=codec.encode(packet)
            with distinct_routes(),sha_meter() as meter:
                result=source.read('ordinary',state,q,codec.decode(wire))
            assert [sha256(caps.encode(ans)).digest() for ans in result]==caps.decode((d/'golden').read_bytes())
            prices.setdefault(name,{})[extra]=dict(warm=len(wire),frontier=len(packet[-1][3])//32,
                calls=len(q),blocks=meter['blocks'],root=table.root.hex(),digest=sha256(wire).hexdigest())
    (out/'weighted-large.json').write_text(json.dumps(prices,indent=2,sort_keys=True)+'\n')
    return {k:{a:v['warm'] for a,v in d.items()} for k,d in prices.items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'))
    print(json.dumps(run(p.parse_args().root)))
