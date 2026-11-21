"""Verify hot-key, multi-key, empty and arbitrary chronological windows under an authenticated occurrence store."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

import checkpoint_manifest as manifest
import counted_occurrence_log as counted
from ct_cold_disclosure import TreeHash
from dyadic_sis import Vector
import external_prefix_caps as caps
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path
import run_row_log
import sis_run_forest as sis
from sis_root_emitter import RawEmitter
import versioned_slot_log as log


def reject(operation, message=None):
    try:
        operation()
    except ValueError as e:
        if message:
            assert message in str(e), str(e)
        return
    raise AssertionError("accepted an incomplete original window")


def check(b,engine=sis):
    hot = b"recurring"
    keys = [f"group-{j}".encode() for j in range(6)]
    labels = [([] if not i%11 else [hot,keys[i%6],hot]+([keys[(i+2)%6]] if not i%3 else [])) for i in range(92)]
    raw = [caps.encode([i,g]) for i,g in enumerate(labels)]
    tree = Directory(TreeHash,True)
    for body in raw:
        tree.append_leaf(TreeHash.leaf(body))
    domain = sha256(b"counted occurrence test").digest()
    p = log.Profile(b"counted-occurrences",domain,sha256(b"boot").digest(),bits=2,depth=2,capacity=6)
    w = log.Archive(p,tree,raw)
    cuts,frames,packets = [w.cut],[],[]
    for end in (1,5,18,33,60,len(raw)):
        start = cuts[-1].size
        source,heads = manifest.make(domain,start,raw[start:end],labels[start:end],tree_catalogue=True)
        frame = log.SourceFrame(cuts[-1].continuation,sha256(b"step"+bytes([end])).digest(),source.statement())
        packets.append(w.append(frame,source,heads))
        frames.append(frame)
        cuts.append(w.cut)
    rp = run_row_log.PackedProfile(p,b,256,engine=engine)
    mapped = run_row_log.Comparison(rp,w,cuts,frames,packets)
    cp = counted.Profile(rp,512)
    a = counted.Archive(cp,mapped,w,cuts,frames,labels,raw)
    current = RawEmitter(cp) if engine is sis else None
    if current:
        assert current.cut == a.by_size[0]
        for frame,native in zip(frames,cuts[1:],strict=True):
            start = current.cut.directory.size
            assert current.append(frame,raw[start:native.size],labels[start:native.size]) == a.by_size[native.size]
    queries = returned = most = max_occ = query_bytes = payload_bytes = 0
    three = hot_wire = None
    for native in cuts:
        view = a.by_size[native.size]
        for asked in sorted({0,native.size//2,native.size}):
            root = tree.at(asked).root
            bridge = consistency_path(tree.at(native.size),asked)
            for key in (hot,*keys,b"unknown"):
                for low,high in {(0,asked),(asked//4,3*asked//4),(asked,asked)}:
                    truth = tuple((i,raw[i]) for i in range(low,high) if key in labels[i])
                    for latest in (False,True):
                        packet = a.query(native,key,low,high,latest)
                        actual = counted.read_original(cp,view,asked,root,bridge,key,low,high,latest,packet)
                        assert actual == (truth[-1:] if latest else truth)
                        fields = caps.decode(packet)
                        n = len(fields[3])
                        assert n <= (2 if latest else 3)
                        if native == cuts[-1] and n == 3 and key == hot and actual and not latest:
                            three = native,key,low,high,packet
                        if native == cuts[-1] and key == hot and low == 0 and high == len(raw) and not latest:
                            hot_wire = len(packet)
                        most, max_occ = max(most,n), max(max_occ,len(actual))
                        query_bytes += len(packet)
                        payload_bytes += sum(len(v[1]) for v in fields[4])
                        returned += len(actual)
                        queries += 1
    assert three and most == 3 and max_occ >= 80
    native,key,low,high,packet = three
    actual = a.by_size[native.size]
    v = caps.decode(packet)
    v[4].pop()
    reject(lambda: counted.query(cp,actual,key,low,high,False,caps.encode(v)))
    v = caps.decode(packet)
    v[4][0][1] = raw[0]
    reject(lambda: counted.query(cp,actual,key,low,high,False,caps.encode(v)))
    v = caps.decode(packet)
    v[3].pop()
    reject(lambda: counted.query(cp,actual,key,low,high,False,caps.encode(v)))
    v = caps.decode(a.packets[-1])
    v[1][-1][1][-1][1] = bytes(32)
    reject(lambda: counted.verify(cp,a.by_size[cuts[-2].size],frames[-1],caps.encode(v)), "checked original mapping")
    pairs = prefix_bytes = 0
    for j,later in enumerate(cuts):
        for earlier in cuts[:j+1]:
            first,last = a.by_size[earlier.size],a.by_size[later.size]
            proof = a.archive_prefix(tree,earlier.size,later.size)
            counted.check_archive_prefix(cp,first,last,proof)
            prefix_bytes += len(proof)
            pairs += 1
    return dict(setup=b.identity.hex() if b is not None else None,records=len(raw),distinct_event_rows=len(a.records),cuts=len(cuts),
                checked_windows=queries,returned_records=returned,largest_result=max_occ,most_event_anchors=most,
                arbitrary_archive_pairs=pairs,changed_witnesses_rejected=4,full_hot_wire_bytes=hot_wire,
                query_bytes=query_bytes,returned_payload_bytes=payload_bytes,all_prefix_bytes=prefix_bytes,
                transition_bytes=sum(map(len,a.packets)),root_only_columns_bytes=current.columns.public_bytes if current else None,
                independently_recomputed_checkpoints=len(cuts) if current else 0)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("parameters",type=Path,nargs="?")
    parser.add_argument("--hash-belt",action="store_true")
    args = parser.parse_args()
    if args.hash_belt:
        import hash_row_forest
        result = check(None,hash_row_forest)
    elif args.parameters:
        result = check(Vector.read(args.parameters))
    else:
        parser.error("choose the hash belt or provide a SIS setup path")
    print(json.dumps(result,indent=2))
