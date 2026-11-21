"""Check order-independent birth roots across mixed scalar and shared insertions."""

from hashlib import sha256
import json
from random import Random

import birth_registry as b
from check_causal_graph_log import reject
from ct_balance_log import route


def main():
    scope=sha256(b'matched immutable birth commitments').digest()
    rng=Random(3156)
    keys=[route(f'name-{j}'.encode()) for j in range(100)]
    rng.shuffle(keys)
    direct,shared=b.Archive(),b.Archive()
    start=0
    for n in (3,1,14,40,2,40):
        batch={k:j for j,k in enumerate(keys[start:start+n],start)}
        for k,pos in reversed(list(batch.items())):
            direct.register(scope,k,pos)
        old=shared.root
        wire=shared.register_batch(scope,batch)
        assert b.insert_batch(scope,old,batch,wire)==shared.root==direct.root
        reject(lambda:b.insert_batch(scope,old,batch,wire+b'x'))
        saved=shared.root
        reject(lambda:shared.register_batch(scope,{keys[start]:1000}))
        assert shared.root==saved
        start+=n
    assert start==len(keys)
    for i,k in enumerate(keys):
        assert b.first(scope,shared.root,k,b.compact(k,shared.open(k)))==i
    return dict(unique_keys=100,updates=6,repeated_first_rejected_without_mutation=True)


if __name__=='__main__':
    print(json.dumps(main()))
