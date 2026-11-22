"""Check combinatorial numbers, sparse side information, and exact source hashes on adversarial group shapes."""

from collections import defaultdict
from hashlib import sha256
from itertools import combinations

from check_shared_issuance_cover import reject
import checkpoint_manifest as manifests
import compact_manifest_projection as coverage
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader


def numbering():
    cases = 0
    for n in range(12):
        for k in range(n+1):
            values = coverage.Subsets(n,k)
            seen = set()
            for selected in combinations(range(n),k):
                raw = values.encode(list(selected))
                r = Reader(raw)
                assert values.read(r) == list(selected)
                r.done()
                seen.add(raw)
                cases += 1
            assert len(seen)==values.count
            if values.count < 1 << (8*values.width):
                reject(lambda:values.read(Reader(values.count.to_bytes(values.width,"big"))))
    assert coverage.Subsets(1<<20,1<<19).width is None
    reject(lambda: coverage.natural(Reader(b"\x82\x00")))
    return cases


def run():
    policy = sha256(b"original scope membership encoding").digest()
    data = [i.to_bytes(2,"big") for i in range(544)]
    names = [tuple(k for mod,k in ((2,b"even"),(3,b"third"),(5,b"fifth"),(17,b"rare"),(1,b"all")) if i%mod==0)
             if i>=7 else () for i in range(len(data))]
    starts = (0,7,17,32,len(data))
    frames, original = [], defaultdict(list)
    for i,(a,b) in enumerate(zip(starts, starts[1:]),1):
        frame,_ = manifests.make(policy,a,data[a:b],names[a:b])
        frames.append(frame)
        for p in range(a,b):
            for name in names[p]:
                original[i,route(name)].append(p)
    routes = [route(k) for k in (b"all",b"even",b"fifth",b"rare",b"third",b"missing")]
    cases = 0
    for stride in (1,3,51,10000):
        leaves = {i:data[i] for i in range(0,len(data),stride)}
        for hot in ((),routes,routes[::2],list(reversed(routes))):
            for required in (set(),set(original)):
                extra = {p:TreeHash.leaf(data[p]) for g in required for p in original[g] if p not in leaves}
                w = coverage.encode(frames,hot,leaves,extra=extra,positions=original,required=required)
                decoded, positions = coverage.decode_frames(policy,len(frames),len(data),w,hot,leaves,extra=extra)
                assert tuple(frames)==decoded and required.issubset(positions)
                assert all(tuple(original[k])==v for k,v in positions.items())
                reject(lambda:coverage.decode_frames(policy,len(frames),len(data),w[:-1],hot,leaves,extra=extra))
                reject(lambda:coverage.decode_frames(policy,len(frames),len(data),w+b"!",hot,leaves,extra=extra))
                cases+=1
    return dict(exact_subset_encodings=numbering(),round_trips=cases)


if __name__ == "__main__":
    print(run())
