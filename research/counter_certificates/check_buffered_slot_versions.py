"""Test detached historical slot openings and verify the amortized base-table charges."""

from hashlib import sha256
from itertools import product
import json
from random import Random

import cbor2
from buffered_slot_versions import Archive,Pin,Profile,read,read_many,transition


def rejects(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted an inconsistent slot proof")


def small():
    tests = changed = 0
    for count in (True,False):
        p = Profile(sha256(b"small slot tests").digest(),1,2,3,1,increments=count)
        for keys in product(range(4),repeat=4):
            archive,values = Archive(p),[0]*4
            history = [(archive.pin,values.copy())]
            for t,slot in enumerate(keys,1):
                value = 1 if count else (13*t+slot)%16
                old = archive.pin
                proof = archive.append(slot,value)
                assert transition(p,old,slot,value,proof) == archive.pin
                if t == 3:
                    rejects(lambda:transition(p,old,slot,value,cbor2.dumps(cbor2.loads(proof)+[None],canonical=True)))
                    changed += 1
                values[slot] = values[slot]+1 if count else value
                history.append((archive.pin,values.copy()))
            for pin,truth in history:
                for i,x in enumerate(truth):
                    assert read(p,pin,i,archive.opening(pin,i)) == x
                    tests += 1
                for keys_at_cut in ((),(0,2),(1,2,3),(0,1,2,3)):
                    packet = archive.opening_many(pin,keys_at_cut)
                    assert read_many(p,pin,keys_at_cut,packet) == {i:truth[i] for i in keys_at_cut}
            rejects(lambda:transition(p,Pin(old.updates,b"X"*32),slot,value,proof))
            changed += 1
    return tests,changed


def wide():
    rng = Random(793)
    report = []
    for bits,d,g in ((2,4,32),(4,3,64),(3,1,12),(1,8,11)):
        p = Profile(sha256(b"wide slot controls").digest(),bits,d,g,2)
        arc = Archive(p)
        work = dict(visits=0,flushes=0,child_roots=0)
        n = 2048
        frozen = []
        values = [0]*p.limit
        for t in range(n):
            slot = rng.randrange(p.limit) if t%3 else t%3
            old = arc.pin
            proof = arc.append(slot)
            assert transition(p,old,slot,1,proof,work=work)==arc.pin
            values[slot] += 1
            if t%139 == 0:
                frozen.append((arc.pin,slot,values[slot],arc.opening(arc.pin,slot)))
        for pin,slot,value,original in frozen:
            assert read(p,pin,slot,original) == value and original == arc.opening(pin,slot)
            packet = cbor2.loads(original)
            bad = bytearray(packet[0]); bad[-1] ^= 1; packet[0] = bytes(bad)
            rejects(lambda:read(p,pin,slot,cbor2.dumps(packet,canonical=True)))
        keys = tuple(sorted(set(rng.randrange(p.limit) for _ in range(40))))
        multi = arc.opening_many(arc.pin,keys)
        assert read_many(p,arc.pin,keys,multi) == {i:values[i] for i in keys}
        rejects(lambda:read_many(p,arc.pin,keys,cbor2.dumps(cbor2.loads(multi)+[None],canonical=True)))
        assert work["flushes"] <= (d-1)*n//g
        assert work["child_roots"] == p.degree*work["flushes"]
        assert work["visits"] <= n+work["child_roots"]
        report.append(dict(radix=p.degree,levels=d,pending=g,updates=n,**work))
    return report


if __name__ == "__main__":
    n,fail = small()
    print(json.dumps(dict(old_openings=n,rejected_changes=fail,profiles=wide()),indent=2))
