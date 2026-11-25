"""Check detached update and old-query semantics, including a touched donor at a promotion."""

from collections import Counter
from copy import deepcopy
from random import Random

from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from incidence_directory import GENESIS,Publisher,check_update
from incidence_query import read,serve
from incidence_query_codec import alternatives
from packed_digit_runs import require


def reject(call):
    try:
        call()
    except (ValueError,IndexError,StopIteration,TypeError,EOFError):
        return
    raise ValueError('accepted incorrect cumulative evidence')


def trial(seed,mode):
    rng = Random(seed)
    names = [b'key-'+bytes([65+i]) for i in range(20)]
    owner,pin = Publisher(mode),GENESIS
    data,history,positions = [],[],{k:[] for k in names}
    totals = Counter()
    for e in range(25):
        keys = rng.sample(names,rng.randrange(len(names)+1))
        current = {k:[] for k in keys}
        for i in range(rng.randrange(1,5)):
            body = f'original-{seed}-{e}-{i}'.encode()
            p,h = len(data),TreeHash.leaf(body)
            data.append(body)
            for k in keys:
                if not i or rng.randrange(2):
                    current[k].append((p,h))
                    positions[k].append(p)
        src = sorted(current.items())
        previous = pin
        snap,wire,price = owner.append(src)
        pin,checked = check_update(pin,src,mode,wire,claimed=snap.pin)
        require(price == checked,'native processing differs in the detached receiver')
        history.append((snap,len(data)))
        totals.update(price)
        if src and e > 0:
            vals = decode(wire)
            reject(lambda:check_update(previous,src,mode,encode([*vals[:-2],vals[-2],vals[-1]+[[]]])))
            bad = deepcopy(vals)
            bad[3] = bytes(32)
            reject(lambda:check_update(previous,src,mode,encode(bad)))
            if any(a is not None for a in vals[1]):
                bad = deepcopy(vals)
                a = next(v for v in bad[1] if v is not None)
                a[0] += 100000
                reject(lambda:check_update(previous,src,mode,encode(bad)))
                bad = deepcopy(vals)
                i = next(i for i,v in enumerate(bad[1]) if v is not None)
                bad[1][i] = None
                reject(lambda:check_update(previous,src,mode,encode(bad)))
        require(sum(len(x) for x in owner.physical.values()) == len(owner.where) == pin.keys,
                'retained directory lost or duplicated a registered name')
    queries = 0
    for snap,t in history:
        for key in [*rng.sample(names,4),b'absent']:
            for lo,hi,last in ((0,t,False),(t//2,t,False),(t//3,t//3,False),(0,t,True),(0,min(1,t),True)):
                proof,ps = serve(owner,snap,t,key,lo,hi,latest=last)
                wanted = [p for p in positions.get(key,[]) if lo<=p<hi]
                if last:
                    wanted = wanted[-1:]
                bodies = [data[i] for i in ps]
                answer = read(snap.pin,mode,t,key,lo,hi,proof,bodies,latest=last)
                require(ps == wanted and answer == list(zip(wanted,bodies)),'wrong genuine old occurrence window')
                for _,packed in alternatives(owner,snap,key,lo,hi,last,proof):
                    require(read(snap.pin,mode,t,key,lo,hi,packed,bodies,latest=last) == answer,
                            'compact evidence changed an original answer')
                if ps:
                    reject(lambda:read(snap.pin,mode,t,key,lo,hi,proof,[b'altered',*bodies[1:]],latest=last))
                queries += 1
    if mode == 'frequency':
        require(totals['donors'] > 0,'fixture did not exercise a packed relocation')
    return queries,totals


if __name__ == '__main__':
    out = Counter()
    queries = 0
    for s in range(8):
        for mode in ('frequency','fixed'):
            n,cost = trial(s,mode)
            queries += n
            out.update(cost)
    print(queries,'checked historical queries;',out['groups'],'original key changes;',out['donors'],'donors')
