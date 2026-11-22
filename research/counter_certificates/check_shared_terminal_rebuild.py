"""Price eager publisher versus final-shape typed BI hashing on actual detached window packets with identical answers."""

import argparse
from functools import partial
from hashlib import sha256
import json
from unittest.mock import patch

from check_alphabetic_menu_large import sha_meter
from check_run_large_queries import distinct_routes
from check_shared_native_histories import ROOT,obtain,querysets
import external_prefix_caps as caps
import shared_native_histories as native
import shared_window_codec as codec


def run(case,n):
    state=obtain(case,n);src=state.sources['ordinary']
    area=ROOT/(case+str(n))/'native';table=json.loads((area/'checked.json').read_bytes());reports={}
    for name,(q,gold) in querysets(state,case,n).items():
        best=min((v['warm'],k) for k,v in table[name].items() if 'warm' in v)
        wire=(area/(name+'-'+best[1]+'.warm')).read_bytes()
        report={}
        for eager in (True,False):
            constructor=partial(native.typed_items,eager=eager)
            with patch.object(native,'typed_items',constructor),distinct_routes(),sha_meter() as cost:
                answers=native.read(src,q,codec.decode(wire))
            assert [sha256(caps.encode(z)).digest() for z in answers]==gold
            report['eager' if eager else 'final_shape']=cost['blocks']
        assert report['final_shape']<=report['eager']
        reports[name]=dict(**report,packet_sha256=sha256(wire).hexdigest(),warm=len(wire))
        print(name,reports[name],flush=True)
    (area/'fresh-hash-counts.json').write_text(json.dumps(reports,indent=2)+'\n')


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__);cli.add_argument('case');cli.add_argument('n',type=int)
    args=cli.parse_args();run(args.case,args.n)
