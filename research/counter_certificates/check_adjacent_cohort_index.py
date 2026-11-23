"""Check all old gaps and posting heads, plus rejected state/slot substitutions under the same native root."""

from bisect import bisect_left
from copy import deepcopy
from hashlib import sha256
from random import Random

from adjacent_cohort_index import Archive,SmallSession,lookup,update
from adjacent_cohort_archive import dump,load


def rejected(call):
    try:
        call()
    except (ValueError,IndexError,TypeError):
        return
    raise AssertionError('invalid ID, gap or original state accepted')


def run():
    rng = Random(98731)
    checks = 0
    for trial in range(22):
        arc = Archive()
        roots = [{}]
        for epoch in range(1,25):
            prior = roots[-1]
            keys = rng.sample(range(0,80,2),rng.randrange(0,13))
            changes = [(k,prior.get(k),sha256(bytes([trial,epoch,k])).digest()) for k in keys]
            old = arc.states[-1]
            packet,_ = arc.append(changes,rng.randrange(2))
            cuts,desc,preds,stream = packet
            if stream:
                rejected(lambda:update(SmallSession(proof=stream[:-1]),old,changes,cuts,desc,preds))
            if desc:
                bad=deepcopy(desc)
                bad[0][1]=old.count
                rejected(lambda:update(SmallSession(proof=stream),old,changes,cuts,bad,preds))
            roots.append({**prior,**{k:v for k,_,v in changes}})
        blob,_ = dump(arc)
        frozen = load(blob)
        assert frozen.states==arc.states
        for epoch,values in enumerate(roots):
            state = arc.states[epoch]
            names = sorted(values)
            for key in range(81):
                q = bisect_left(names,key)
                pred = names[q-1] if q else None
                fact = arc.at(key,epoch,predecessor=pred)
                proof = SmallSession(store=arc.store)
                assert lookup(proof,state,key,fact)==values.get(key)
                client = SmallSession(proof=proof.emitted)
                assert lookup(client,state,key,fact)==values.get(key)
                client.finish()
                packed,proof = frozen.opening(key,epoch)
                check = SmallSession(proof=proof)
                assert lookup(check,state,key,packed)==values.get(key)
                check.finish()
                if fact is not None:
                    bad=fact.copy();bad[4]=bytes(32)
                    rejected(lambda:lookup(SmallSession(proof=proof),state,key,bad))
                checks+=1
        arc.close()
    print(checks,'complete historical positive/negative key opens and invalid birth-ID transitions')


if __name__=='__main__':
    run()
