"""Independently vary private posting spacing and check the signed raw interface."""

from hashlib import sha256
import json

from check_coarse_rank_source import check as source_check
from coarse_rank_accelerated import AcceleratedSuite, AcceleratedTape
from coarse_rank_summaries import SummaryProfile, read


def check():
    p = SummaryProfile(sha256(b'private posting spacing').digest(),10,3,8,2,2)
    backends = [AcceleratedTape(p, 2, seed=width, sample_stride=width) for width in (1,2,4,8)]
    pins = []
    for i in range(211):
        d = backends[0].positions.slots
        slot = d if i%6 == 0 else i%d
        for backend in backends:
            backend.append(slot)
        assert all(backend.pin() == backends[0].pin() for backend in backends[1:])
        if i%19 == 0:
            pins.append(backends[0].pin())
    samples = []
    for backend in backends:
        backend.detach()
        edges = [e for level in backend.positions.edges for e in level]
        count = sum(len(e.samples) for e in edges)
        assert count <= p.depth*backend.positions.rows//backend.sample_stride+len(edges)
        samples.append(count)
    queries = 0
    for pin in pins:
        for slot in {0,pin.slots//2,pin.slots-1}:
            expected = backends[0].prove(pin,slot)
            for backend in backends[1:]:
                proof = backend.prove(pin,slot)
                assert proof == expected and read(p,pin,slot,proof) == proof.posting.entry.fields[0]
                queries += 1
    assert samples == sorted(samples,reverse=True) and len(set(samples)) == len(samples)
    return dict(samples=samples, identical_queries=queries, full=source_check(True,lambda original:
                AcceleratedSuite(original,retained_every=2,sample_stride=2)), timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
