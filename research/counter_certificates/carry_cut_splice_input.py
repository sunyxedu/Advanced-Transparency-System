"""Encode existing CARRY columns and the actual old peak cuts for the cut-verifying guest."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from struct import pack
from types import SimpleNamespace

from catalog_splice_epoch import untouched
from check_carry_splice_source import OUT, REG, assets
from check_causal_cochange_origin import location, physical, public
from check_ordered_catalog_source import HOST, field
from ct_semantic_index import verified_journal
from external_prefix_caps import decode
import fork_checkpoint
from issued_catalog_splice import publish
from monotone_graph import Reader
from ordered_catalog_receipt import _decode, digest
from ordered_catalog_splice import leaf
from packed_digit_runs import require
from shared_manifest_source import TAG, _payload
from vindex_cold_public import decode_increasing


def old_cut(trees, packet, refine):
    components = _decode([digest(x) for x in trees], packet) if trees else []
    stops = {digest(v) for _, leaves in components for v in leaves}
    opened = []
    order = []
    changed = False
    for root in trees:
        tasks = [(root, False)]
        operations = []
        width = 0
        while tasks:
            v, done = tasks.pop()
            if done:
                operations.append(None)
            elif digest(v) in stops and not (refine and not changed and v.left is not None):
                operations.append(v.head)
                order.append(v)
                width += 1
            else:
                if digest(v) in stops:
                    # Deliberate noncoarsest witness with valid historical hashes.
                    stops.update((digest(v.left), digest(v.right)))
                    changed = True
                tasks.extend(((v, True), (v.right, False), (v.left, False)))
        opened.append((width, operations))
    return opened, order, changed


def input_for(case, limit=None, *, refine=False):
    name, archive, _, archived_names, all_dates, _, signature, frames, pins, saved_cuts, _ = assets(case)
    _, trust, _, _, notes = public(case)
    limit = all_dates[-1] if limit is None else limit
    require(limit in all_dates, "unknown original issuance")
    count = all_dates.index(limit) + 1
    folder = REG/case/str(all_dates[-1])
    if count == 2 and case == "sabre":
        parent = physical(case)
        signature = decode((location(case)/"early.signature").read_bytes())
    else:
        parent = folder/"published"/str(count)/"source.receipt"
    prior = verified_journal(HOST, trust.raw_image.hex(), parent)
    saved_dates, columns, words = decode((OUT/name/"authorized-relation.cbor").read_bytes())
    names = {k: decode_increasing(v) for k,v in columns}
    require(names == archived_names and saved_dates == all_dates, "wrong stored source relation")
    mapped = sorted({p for ps in names.values() for p in ps})
    require(len(words) == 32*len(mapped), "wrong original raw leaf table")
    hashed = {p: words[32*i:32*(i+1)] for i,p in enumerate(mapped)}
    names = {k: ps[:bisect_left(ps,limit)] for k,ps in names.items() if ps[0] < limit}
    keys = {k:i for i,k in enumerate(names)}
    by_p = defaultdict(list)
    for k,ps in names.items():
        for p in ps:
            by_p[p].append(k)
    job = bytearray(b"OCcut001" + trust.raw_image + field(prior) + pack(">I",len(keys)))
    at = {}
    for k in keys:
        at.setdefault("name",len(job)+4)
        job.extend(field(k))
    expected = bytearray(b"OCcat001" + trust.raw_image + trust.policy + sha256(prior).digest() + pack(">I",count))
    retained = Reader((folder/"normalized").read_bytes())
    require(retained.take(8) == TAG, "wrong original CARRY frames")
    old = []
    old_total = 0
    base = 0
    chain = fork_checkpoint.EMPTY_CHAIN
    mutated = False
    stages = []
    history = []
    for e, (end,tiles) in enumerate(frames[:count]):
        manifest = _payload(retained,trust.policy,base,retained.number(4),retained.number(4))
        require(base + manifest.count == end and b"".join(manifest.roots) == tiles, "wrong genuine raw tiles")
        chain = fork_checkpoint.append(chain,manifest.statement())
        job.extend(pack(">I",end-base))
        at.setdefault("tile",len(job))
        job.extend(tiles)
        positions = mapped[bisect_left(mapped,base):bisect_left(mapped,end)]
        pos_index = {p:i for i,p in enumerate(positions)}
        job.extend(pack(">I",len(positions)))
        incoming = []
        emitting = defaultdict(list)
        for p in positions:
            job.extend(pack(">II",p-base,len(by_p[p])))
            at.setdefault("mapped_hash",len(job))
            job.extend(hashed[p])
            for k in by_p[p]:
                emitting[k].append(pos_index[p])
                incoming.append(leaf(k,p,hashed[p]))
        job.extend(pack(">I",len(emitting)))
        for k in sorted(emitting):
            refs = emitting[k]
            job.extend(pack(">II",keys[k],len(refs)))
            if len(refs) >= 2:
                at.setdefault("group_indices",len(job))
            for j in refs:
                job.extend(pack(">I",j))
        start = untouched(old_total,len(incoming))
        new, cut, costs = publish(old,incoming)
        require(cut == saved_cuts[e] and [digest(v) for v in new] == pins[e][3], "different stored original peak")
        opened, pieces, extra = old_cut(old[start:], cut, refine and not mutated)
        mutated |= extra
        for size, ops in opened:
            job.extend(pack(">I",size))
            for v in ops:
                if v is None:
                    job.append(1)
                else:
                    job.append(0)
                    job.extend(pack(">QIIQ",v.n,v.height,keys[v.lo[0]],v.lo[1]))
                    if v.n > 1:
                        job.extend(pack(">IQ",keys[v.hi[0]],v.hi[1]))
                    at.setdefault("old_head",len(job))
                    job.extend(v.body)
        old_ids = {digest(v):i for i,v in enumerate(pieces)}
        ids = {v.head.lo:i+len(pieces) for i,v in enumerate(incoming)}
        for root in new[start:]:
            task = [root]
            spots = []
            while task:
                v = task.pop()
                if digest(v) in old_ids:
                    i = old_ids[digest(v)]
                elif v.left is None:
                    i = ids[v.head.lo]
                else:
                    task.extend((v.right,v.left))
                    continue
                spots.append(len(job))
                job.extend(pack(">I",i))
            if len(spots) >= 2:
                at.setdefault("permutation",spots[0])
        old_count = sum(x.head.n for x in new[start:])
        rebuilt = len(new)-start
        stages.append(dict(end=end, raw_rows=end-base, tiles=len(tiles)//32, mapped=len(positions),
                           fresh=len(incoming), groups=len(emitting), **costs,
                           full_peak_hashes=3*old_count-2*rebuilt))
        old_total += len(incoming)
        require(pins[e][0] == end and old_total == pins[e][2],"wrong issued dimensions")
        expected.extend(pack(">Q",end) + pins[e][1] + chain + pack(">QI",old_total,len(new)))
        for v in new:
            expected.extend(pack(">Q",v.head.n) + digest(v))
        history.append(new)
        old = new
        base = end
    require(not refine or mutated, "expected at least one reusable old internal subtree")
    require(prior == fork_checkpoint.source_journal(trust.policy,base,count,chain),"different original CARRY parent")
    return SimpleNamespace(job=bytes(job), journal=bytes(expected), at=at, stages=stages, parent=parent,
                           trust=trust, signed=signature, notes=notes, size=limit, names=names, history=history,
                           archive=archive, prior=prior)
