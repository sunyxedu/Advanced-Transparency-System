"""Check detached version joins, posting extensions and every old keyed window against original records."""

from hashlib import sha256
import json
from random import Random

import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from rank_page_cover import Directory
import versioned_slot_log as log


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted a changed checkpoint, version or original payload")


def main():
    rng = Random(3701)
    keys = [f"key-{i}".encode() for i in range(15)]
    labels = [[],[keys[0]],[keys[0],keys[1],keys[0]],[]]
    for i in range(92):
        batch = rng.sample(keys,rng.randrange(5))
        if i%5: batch.append(keys[0])
        labels.append(batch)
    raw = [caps.encode([i,items]) for i,items in enumerate(labels)]
    tree = Directory(TreeHash,True)
    for row in raw: tree.append_leaf(TreeHash.leaf(row))
    p = log.Profile(b"versioned-log test",sha256(b"emit row keys").digest(),sha256(b"boot").digest(),
                    bits=2,depth=3,capacity=7)
    archive = log.Archive(p,tree,raw)
    cuts,updates = [archive.cut],[]
    ends = [1,2,3,4,7,15,23,39,56,75,len(raw)]
    for lo,hi in zip([0,*ends[:-1]],ends,strict=True):
        src,heads = manifest.make(p.policy,lo,raw[lo:hi],labels[lo:hi],tree_catalogue=True)
        frame = log.SourceFrame(cuts[-1].continuation,sha256(b"state"+hi.to_bytes(8,"big")).digest(),src.statement())
        proof = archive.append(frame,src,heads)
        cut = log.verify(p,cuts[-1],frame,proof)
        assert cut == archive.cut and cut.raw == tree.at(hi).root
        cuts.append(cut)
        updates.append((frame,proof))
    checks = 0
    for cut in cuts:
        for key in (*keys,b"absent"):
            for lo,hi in {(0,cut.size),(cut.size//3,cut.size),(cut.size//4,cut.size//2),(cut.size,cut.size)}:
                want = tuple((i,raw[i]) for i in range(lo,hi) if key in labels[i])
                for latest in (True,False):
                    wire = archive.query(cut,key,lo,hi,latest)
                    assert log.query(p,cut,key,lo,hi,latest,wire) == (want[-1:] if latest else want)
                    checks += 1
    # Both old and replacement rows genuinely occur under this same final RowLog root.
    cut = cuts[-1]
    key = keys[0]
    v = caps.decode(archive.query(cut,key,0,cut.size,True))
    slot = v[0]
    prior = archive.by_slot[slot][-2]
    v[2:5] = [prior,archive.bodies[prior],list(log.inclusion_path(archive.rows.at(cut.row_count),prior))]
    rejected(lambda:log.query(p,cut,key,0,cut.size,True,caps.encode(v)))
    frame,proof = updates[-1]
    fields = caps.decode(proof)
    fields[6].append(False)
    rejected(lambda:log.verify(p,cuts[-2],frame,caps.encode(fields)))
    fields = caps.decode(proof)
    fields[0][2] = fields[0][2][1:]
    rejected(lambda:log.verify(p,cuts[-2],frame,caps.encode(fields)))
    print(json.dumps(dict(records=len(raw),cuts=len(ends),rows=cut.row_count,slots=cut.used,historical_queries=checks,
                          repaired_version_exceeds_occurrences=any(log.Row.parse(archive.bodies[i],cut).version>
                          log.Row.parse(archive.bodies[i],cut).head.inputs for i in [r[-1] for r in archive.by_slot[1:]]),
                          changed_witnesses_rejected=3),indent=2))


if __name__ == "__main__":
    main()
