"""Check point/batch projections exhaustively, then exercise the sharp example using native Torchwood proof bytes."""

from itertools import combinations, product
import json
from pathlib import Path
from struct import pack

from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import minimum_cache, snapshot_cache
from lifetime_query_chains import _allocate, balance, balanced_positions, coextensive_chains, point_work, worst_chain_batch
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common, write_map
from vindex_external_audit import ExternalAudit, SourceValues, verify_lookup
from vindex_lifetime_cache import Reader, native_lifetimes, write_cache


AREA = Path("tmp/native-lifetime-minmax-2026-11-25/separation")


def exhaustive():
    count = 0
    for n in range(13):
        for k in range(n + 1):
            balanced = list(balanced_positions(n, k))
            for r in range(1, n + 2):
                def cost(positions):
                    cuts = [-1, *positions, n]
                    gaps = sorted((b-a-1 for a,b in zip(cuts,cuts[1:])), reverse=True)
                    return sum(gaps[:r])
                best = min(cost(indices) for indices in combinations(range(n), k))
                require(best == cost(balanced) == worst_chain_batch(n, k, r), "incorrect sharp chain batch formula")
                count += 1
    pools = 0
    for lengths in product(range(1, 5), repeat=3):
        for k in range(sum(lengths)+1):
            ranges = [range(n+1) for n in lengths]
            def cost(allocation):
                return max(n//(c+1) for n,c in zip(lengths, allocation, strict=True))
            best = min(cost(alloc) for alloc in product(*ranges) if sum(alloc)==k)
            result = _allocate(lengths,k)
            require(sum(result)==k and cost(result)==best, "pooled single-point allocation is suboptimal")
            pools += 1
    return count, pools


def native_family(height, epochs, area=AREA):
    d = 1 << height
    folder = area / f"{height}-{epochs}"
    folder.mkdir(parents=True, exist_ok=True)
    src = folder / "original"
    keys = [format(i, f"0{height}b").encode() for i in range(d)]
    rawtops = []
    with (folder / "raw.frames").open("wb") as stream:
        raw = SourceValues(folder)
        try:
            for p in range(d + epochs - 1):
                name = keys[p] if p < d else keys[0]
                body = name + b" " + pack(">Q", p)
                raw.append(stream.tell(), TreeHash.leaf(body))
                stream.write(pack(">I",len(body))+body)
                if p >= d-1:
                    rawtops.append(raw.root())
        finally:
            raw.close()
    (folder / "raw.roots").write_bytes(b"".join(rawtops))
    def events():
        for i,name in enumerate(keys):
            yield name,1,i
            if i == 0:
                for t in range(2, epochs+1):
                    yield name,t,d+t-2
    native = ExternalAudit(src)
    try:
        native.build(events(),epochs)
    finally:
        native.close()
    plan = NativePlan(src)
    pins, rows, periods = native_lifetimes(plan)
    groups = coextensive_chains(plan, rows, periods)
    stationary = 2*d-2-height
    require(len(pins)==epochs and len(rows)==stationary+epochs*height and
            all(len(groups[t,t])==1 and len(groups[t,t][0])==height for t in range(epochs)),
            "expected native ephemeral chain at every issue")
    budgets = [height-1]*epochs
    kept = minimum_cache(periods, budgets)
    whole, anchors = snapshot_cache(periods, budgets)
    require(sum(kept)==stationary+epochs and whole==len(rows) and len(anchors)==epochs,
            "native all-date logarithmic space separation failed")
    improved = balance(groups, rows, kept)
    common = write_common(plan,folder/"common")
    routes = write_map(plan,folder/"rank-derived","rank",leaf_hashes=False,proper_hashes=False)
    shared = sum((src/n).stat().st_size for n in ("keys","positions","perfect"))
    raw_size = sum((folder/("raw."+n)).stat().st_size for n in ("roots","frames","offsets","perfect"))
    result = {}
    for name,mask in (("any_minimum",kept),("balanced_minimum",improved),("all_snapshots",bytearray([1])*len(rows))):
        encoded = write_cache(plan,folder/name,pins,rows,mask)
        paid = {i for i,flag in zip(rows,mask,strict=True) if flag} | pins
        costs = point_work(plan,paid)
        index_bytes = sum(encoded.values()) + sum(common.values()) + sum(routes.values()) + shared
        result[name] = dict(paid_words=sum(mask), index_bytes=index_bytes, raw_and_index_bytes=index_bytes+raw_size,
                            worst_point=max(row[0] for row in costs))
        db = Reader(folder,src,name,mapped=True)
        try:
            for t in (1,epochs//2,epochs):
                maximum,_,_,leaf = costs[t]
                key,_ = db._leaf(leaf)
                db.reset()
                value,proof,_ = db.lookup(t,key)
                verify_lookup(plan.roots[t],key,value,proof)
                require(db.hash_calls==maximum,"maximizing old point does not attain predicted cost")
                if name=="balanced_minimum":
                    require(maximum==height//2,"one actual retained digest did not split the hot path evenly")
        finally:
            db.close()
    mid = epochs//2
    all_but_mid = bytearray(not (a == b == mid-1) for a,b in periods)
    write_cache(plan,folder/"all-except-mid",pins,rows,all_but_mid)
    without = {i for i,flag in zip(rows,all_but_mid,strict=True) if flag} | pins
    max_work,_,_,leaf = point_work(plan,without)[mid]
    db = Reader(folder,src,"all-except-mid",mapped=True)
    try:
        word,_ = db._leaf(leaf)
        db.reset()
        value, proof, _ = db.lookup(mid,word)
        verify_lookup(plan.roots[mid],word,value,proof)
        require(db.hash_calls==max_work==height,"a missing whole snapshot did not force the full chain on one cold point")
    finally:
        db.close()
    return dict(height=height, keys=d, editions=epochs, records=d+epochs-1, common=sum(common.values()),
                routes=sum(routes.values()), posting_and_names=shared, raw=raw_size, results=result)


if __name__ == "__main__":
    checks = exhaustive()
    results = [native_family(h,1<<h) for h in (4,6,8,10,12)]
    (AREA/"frontier.json").write_text(json.dumps(dict(checks=checks,families=results),indent=2)+"\n")
    print(checks,[(r["records"],r["results"]["balanced_minimum"],r["results"]["all_snapshots"]) for r in results])
