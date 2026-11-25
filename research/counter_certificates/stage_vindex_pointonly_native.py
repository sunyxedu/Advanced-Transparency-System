"""Materialize only actual perfect-count POST roots needed by historical VIndex point proofs."""

import argparse
from hashlib import sha256
import json
from struct import pack

from backward_radix_nav_wire import bytes_for, integer, packed_values
from bench_vindex_native_lifetime import OUT as EXISTING
from check_vindex_dated_storage import OLD, LARGE
from check_vindex_lifetime_cache import NAMES
from stage_backward_radix_native import AREA
from vindex_dated_plan import NativePlan
from vindex_external_audit import NODE, VALUE


def lean_radix(dest):
    bank = (dest/"bank").read_bytes()
    n = int.from_bytes(bank[8:16],"big")
    assert bank[:8]==b"BRBANK01" and len(bank)==16+64*n
    (dest/"row-roots").write_bytes(b"RdOnly01"+bank[8:16+32*n])
    original = (dest/"values").read_bytes()
    assert original[:8]==b"RdVal001" and int.from_bytes(original[8:16],"big")==n
    a,b = original[16:18]
    stride = a+b+32
    rows = [original[18+i*stride:18+(i+1)*stride] for i in range(n)]
    assert len(original)==18+stride*n
    pool = {}
    ids = [pool.setdefault(row[-32:],len(pool)) for row in rows]
    bits = max(1,(len(pool)-1).bit_length())
    packed = packed_values(ids,bits)
    dedup = len(packed)+32*len(pool)<32*n
    with (dest/"lean-values").open("wb") as f:
        f.write(pack(">8sQBBQB",b"RdVal002",n,a,b,len(pool) if dedup else n,bits if dedup else 0))
        f.writelines(row[:a+b] for row in rows)
        if dedup:
            f.write(packed)
            f.writelines(pool)
        else:
            f.writelines(row[-32:] for row in rows)
    return sum((dest/k).stat().st_size for k in ("row-roots","names","lean-values","wavelet"))


def write_budget(layout,path,base,limit):
    forks = layout.branch_rows
    rows = [1]*len(layout.hashes)
    for i in range(1,len(rows)+1):
        own = layout.id_by_old[i]
        if own<forks:
            l,r = layout.pairs[own]
            rows[own] = rows[l]+rows[r]
    block = 256
    blocks = (forks+block-1)//block
    addr = bytes_for(forks)
    fixed = 27+(forks+7)//8+(blocks+1)*addr
    if limit < base+fixed:
        raise ValueError("no nonnegative original word budget under the proposed new point archive")
    amount = min(forks,(limit-base-fixed)//32)
    ranked = sorted(range(forks),key=lambda i:(-rows[i],i))
    keep = set(ranked[:amount])
    bitmap = bytearray((forks+7)//8)
    for i in keep:
        bitmap[i//8] |= 1 << (i%8)
    count = 0
    with path.open("wb") as f:
        f.write(pack(">8sQQBH",b"VPBUD001",forks,amount,addr,block))
        f.write(bitmap)
        for i in range(blocks+1):
            f.write(integer(count,addr))
            count += sum(j in keep for j in range(i*block,min((i+1)*block,forks)))
        f.writelines(layout.hashes[i] for i in sorted(keep))
    budget_archive = base+path.stat().st_size
    assert count==amount and budget_archive<=limit
    return dict(comparison_budget=limit,matched_original_point_archive=budget_archive,paid_branch_words=amount,
                largest_omitted_subtree_leaves=max([rows[i] for i in ranked[amount:]],default=1),
                smallest_saved_subtree_leaves=min([rows[i] for i in keep],default=None))


def stage(case):
    dest = AREA/case
    old = LARGE if case=="go" else OLD/NAMES[case]/"dated"
    layout = NativePlan(old)
    nodes = (old/"nodes").read_bytes()
    values = (old/"values").read_bytes()
    perfect = [None]*len(layout.counts)
    for native,handle in layout.id_by_old.items():
        if handle < layout.branch_rows:
            continue
        leaf = handle-layout.branch_rows
        n = layout.counts[leaf]
        if n & (n-1):
            continue
        where = NODE.unpack_from(nodes,(native-1)*NODE.size)[4]
        _,_,count,post = VALUE.unpack_from(values,where)
        assert count==n
        perfect[leaf] = post
    perfect = [v for v in perfect if v is not None]
    words = {}
    ids = [words.setdefault(v,len(words)) for v in perfect]
    bits = max(1,(len(words)-1).bit_length())
    packed = packed_values(ids,bits)
    dedup = len(packed)+32*len(words) < 32*len(perfect)
    with (dest/"vpoint-values").open("wb") as file:
        file.write(pack(">8sQQB",b"VPCORE01",len(perfect),len(words) if dedup else len(perfect),bits if dedup else 0))
        if dedup:
            file.write(packed)
        file.writelines(words if dedup else perfect)
    branch_data = b"".join(layout.hashes[:layout.branch_rows])
    assert (EXISTING/case/"banks/full").read_bytes().startswith(branch_data)
    (dest/"vpoint-branches").write_bytes(branch_data)
    limit = lean_radix(dest)
    native = EXISTING/case
    base = (sum((native/f).stat().st_size for f in ("routing/common","routing/rank-derived","post/keys"))
            +(dest/"vpoint-values").stat().st_size)
    budget=write_budget(layout,dest/"vpoint-budget",base,limit)
    j = dict(supplied_perfect_post_values=len(perfect),unique_perfect_post_values=len(words),pool_deduplicated=dedup,
             branch_versions=layout.branch_rows,leaf_versions=len(layout.counts),
             reused_nonperfect_values=sum(layout.nonperfect),value_file_bytes=(dest/"vpoint-values").stat().st_size,
             branches_file_bytes=len(branch_data),identity=layout.identity.hex(),
             value_file_sha256=sha256((dest/"vpoint-values").read_bytes()).hexdigest(),
             **budget)
    (dest/"vpoint-files.json").write_text(json.dumps(j,indent=2)+"\n")
    print(case,j,flush=True)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("cases",nargs="+",choices=NAMES)
    for case in p.parse_args().cases:
        stage(case)
