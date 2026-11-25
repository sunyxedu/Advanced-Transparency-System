"""Exercise permanent transitions between the ordered registry and packed slots at every honest historical root."""

from collections import Counter,defaultdict
from copy import deepcopy
from random import Random

import adaptive_incidence as hybrid
from check_incidence_directory import reject
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def trial(ratio,seed):
    rng = Random(seed)
    keys = [f'name-{i:02}'.encode() for i in range(32)]
    past,rows,posts,costs = [],[],defaultdict(list),Counter()
    pin,owner = hybrid.GENESIS,hybrid.Publisher(ratio)
    for i in range(48):
        active = keys[:20] if i == 0 else [keys[2],*rng.sample(keys[3:9],i%4)]
        if i%5 == 1:
            active = rng.sample(keys,rng.randrange(2,len(keys)))
        if i%11 == 4:
            active = []
        changes = defaultdict(list)
        for k in active:
            for _ in range(rng.randrange(1,4)):
                p = len(rows)
                body = f'original-{seed}-{i}-{p}'.encode()+k
                rows.append(body)
                changes[k].append((p,TreeHash.leaf(body)))
                posts[k].append(p)
        source = sorted(changes.items())
        snap,wire,work = owner.append(source)
        new,_,_,checked = hybrid.epoch(pin,source,ratio,wire=wire)
        require(snap.pin == new and work.get('groups',0)==checked.get('groups',0),'wrong joint old-root result')
        require(len(owner.where)+len(owner.resident) == new.keys and not (owner.where.keys()&owner.resident.keys()),
                'ambiguous tier ownership')
        if source:
            val = decode(wire)
            reject(lambda:hybrid.epoch(pin,source,ratio,wire=encode([*val[:2],val[2]+b'x',val[3]])))
            if any(a is not None for a in val[1]):
                other = deepcopy(val)
                a = next(a for a in other[1] if a is not None)
                a[0] = 0 if a[0] is None else None
                reject(lambda:hybrid.epoch(pin,source,ratio,wire=encode(other)))
        pin = new
        past.append((snap,len(rows)))
        costs.update(work)
    checked = 0
    for snap,t in past:
        for k in (keys[2],keys[4],keys[16],keys[31],b'none'):
            for lo,hi,last in ((0,t,False),(t//2,t,True),(t//3,t//3,True)):
                options,ps = hybrid.serve(owner,snap,t,k,lo,hi,latest=last)
                expected = [p for p in posts[k] if lo<=p<hi]
                if last:
                    expected = expected[-1:]
                require(expected == ps,'wrong historic membership, absence or latest')
                for _,wire in options:
                    bodies = [rows[p] for p in ps]
                    require(hybrid.read(snap.pin,t,k,lo,hi,wire,bodies,latest=last) == list(zip(ps,bodies)),
                            'wrong genuine native disclosure')
                    if bodies:
                        reject(lambda:hybrid.read(snap.pin,t,k,lo,hi,wire,[b'altered',*bodies[1:]],latest=last))
                    checked += 1
    if ratio <= 2:
        require(costs['first_promotions'] > 0,'no genuine promotion exercised')
    return checked,costs['first_promotions']


if __name__ == '__main__':
    total = moves = 0
    for ratio in (1,2,4,1024):
        for seed in (0,1,2):
            n,m = trial(ratio,seed)
            total+=n
            moves+=m
    print(total,'historical proofs;',moves,'irrevocable verified promotions')
