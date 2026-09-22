from pathlib import Path
import hashlib
import json
import random
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
import model
from test_model import structural_proof

rows=[]
for radix,levels in [(2,0),(2,20),(3,1),(3,2),(3,20),(4,1),(4,2),(4,3),(4,20)]:
    p=model.Profile(radix,levels)
    rng=random.Random(22092026)
    cases=[(8,9),(73,129),(4095,4097)]
    for bits in (16,32,48,60):
        for _ in range(16):
            n=(1<<bits)|rng.getrandbits(bits)
            d=min(n-1,1+rng.getrandbits(rng.randrange(bits)))
            cases.append((n-d,n))
        for h in range(1,64):
            n=p.width(h)+p.delay(h)
            if n.bit_length()==bits:
                cases.extend((n-d,n) for d in (1,2,16,256) if n>d)
    cap=model.crypto.CAPACITY
    for d in (1,2,16,256,cap//2):
        cases.append((cap-d,cap))
    for m,n in cases:
        for kind in model.prior.KINDS:
            pieces,prefix,flags=structural_proof(model.prior.root(m,p,kind),model.prior.root(n,p,kind))
            cut,boundary,a,b,work=model.plan(m,n,p,kind,len(pieces),flags)
            assert boundary==prefix and cut==tuple((x.start,x.start+x.size) for x in pieces)
            rows.append({'radix':radix,'levels':levels,'mode':kind,'old':m,'new':n,'cut':cut,'prefix':prefix,
                         'flags':flags.hex(),'old_ops':a,'new_ops':b,'flags_consumed':work['flags_consumed'],
                         'refinement_splits':work['refinement_splits']})
(HERE/'fixtures/plans.json').write_text(json.dumps(rows,separators=(',',':'))+'\n')
print(json.dumps({'plans':len(rows),'max_endpoint':max(x['new'] for x in rows),
                  'source_sha256':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),HERE.parent/'shape.py',HERE.parent/'model.py',HERE.parent/'test_model.py']}}))
