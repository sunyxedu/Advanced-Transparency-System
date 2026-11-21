"""Check frozen and still-hot hash point witnesses on every original page clock."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from check_causal_graph_log import reject
import external_prefix_caps as caps
import hash_epoch_program as jobs
from hash_window_archive import Archive, ProofSuite
from historical_point_vector import Archive as Vector, Suite


class Export(jobs.Replay):
    def __init__(self, folder=None):
        self.folder,self.serial,self.ids = folder,0,{}
        if folder: folder.mkdir(exist_ok=True,parents=True)

    def prove(self, wire, expected, children=()):
        proof = super().prove(wire,expected,children)
        if self.folder:
            i = self.serial; self.serial+=1
            (self.folder/f'{i}.input').write_bytes(wire)
            (self.folder/f'{i}.claim').write_bytes(expected)
            (self.folder/f'{i}.deps').write_text(' '.join(str(self.ids[sha256(c).digest()]) for c in children)+'\n')
            self.ids[sha256(proof).digest()] = i
        return proof


def check(folder=None):
    suite = Suite(b'historical hash lookup epoch',8,2)
    raw = Vector(suite)
    verifier = ProofSuite(suite, Export(folder))
    cache = Archive(raw,verifier)
    empty = suite.defaults[0].root
    data = [empty]*suite.capacity
    states = [(raw.pin,data.copy())]
    edits = [0,1,2,0,3,0,4,5,6,7,8,8,1,10,12,16,17,4,5]
    for t,i in enumerate(edits):
        value = sha256(bytes([t])).digest()
        raw.write(i,data[i],value);data[i]=value
        reject(lambda:cache.open(raw.pin,i))
        cache.advance()
        leaf,proof = cache.open(raw.pin,i)
        assert leaf == value
        verifier.verify(raw.pin,i,leaf,proof)
        states.append((raw.pin,data.copy()))
    checked = 0
    kinds = set()
    cold = Suite(b'historical hash lookup epoch',8,2)
    cold_reader = ProofSuite(cold,verifier.backend)
    for pin, values in states:
        for i in (0,1,4,8,12,17,63):
            got,packet = cache.open(pin,i)
            assert got == values[i]
            verifier.verify(pin,i,got,packet)
            cold_reader.verify(pin,i,got,packet)
            kinds.update(entry[0] for entry in caps.decode(packet)[1] if entry is not None)
            checked += 1
    assert kinds == {0,1}
    assert len(cold._defaults) == 1
    legacy = caps.encode([b'MEpath01', [None, None]])
    verifier.verify(states[0][0], 0, empty, legacy)
    reject(lambda: verifier.verify(states[0][0], 0, empty, caps.encode([b'MEpath02', [None, None]])))
    pin,values = states[4]
    _, packet = cache.open(pin,0)
    reject(lambda:verifier.verify(pin,0,sha256(values[0]).digest(),packet))
    bad = caps.decode(packet)
    entry = next(e for e in bad[1] if e and e[0]==1)
    entry[3][2] = entry[3][2][:-1] + bytes([entry[3][2][-1]^1])
    reject(lambda:verifier.verify(pin,0,values[0],caps.encode(bad)))
    assert all(p.max_hot <= p.stride for p in cache.pages.values())
    return dict(edits=len(edits), historic_points=checked, native_and_certified=True,
                windows=sum(len(p.compiled) for p in cache.pages.values()),
                closures=sum(p.closures for p in cache.pages.values()),
                max_hot=max(p.max_hot for p in cache.pages.values()), exported=verifier.backend.serial)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--export',type=Path)
    print(json.dumps(check(p.parse_args().export)))
