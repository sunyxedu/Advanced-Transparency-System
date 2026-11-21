"""Re-materialize the actual recursive and shared binary archives at identical original publications."""

import argparse
import hashlib
import json
from pathlib import Path
from random import Random
import subprocess
import sys

import cbor2
from native_hash_layers import HashLayers,MAGIC,real_sha


def worker(mode,symbolic,lanes,compress):
    raw,labels,cuts,policy,tree_catalogue,native = cbor2.loads(sys.stdin.buffer.read())
    assert all(MAGIC not in v for v in [*raw,*(k for group in labels for k in group),policy])
    if compress:
        sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
        from geometric_history.packed_sha_calls import native_compress
        assert callable(native_compress)
    dag = HashLayers(lanes,raw) if symbolic else None
    if dag:
        hashlib.sha256 = dag.sha256
    import checkpoint_manifest as manifest
    import checkpoint_service as service
    import compact_checkpoint_query as cold
    from ct_cold_disclosure import TreeHash
    from rank_page_cover import Directory
    tree,records = Directory(TreeHash,True),[]
    store = service.Archive(mode,policy,Random(20261121),raw_view=(tree,records))
    setup = dag.flush(compress=compress) if dag else {}
    material = dag.material if dag else lambda blob:blob
    states,witnesses,costs = [],[],[]
    for lo,hi in zip([0,*cuts[:-1]],cuts,strict=True):
        for row in raw[lo:hi]:
            tree.append_leaf(TreeHash.leaf(row))
            records.append(row)
        old = store.state
        source,heads = manifest.make(policy,lo,raw[lo:hi],labels[lo:hi],tree_catalogue=tree_catalogue)
        tape,_ = store.ingest(source,heads,source.statement(),stride=1 if mode == 9 else None)
        if dag: costs.append(dag.flush(compress=compress))
        states.append(material(store.state.encode()).hex())
        body = material(source.statement())+material(tape)
        witnesses.append(real_sha(body).hexdigest())
        if native:
            command = [native,"--ordered-source" if mode == 9 else "--bulk-source"]
            wanted = material(service.statement(policy,mode,old,store.state))
            assert subprocess.run(command,input=body,stdout=subprocess.PIPE,check=True).stdout == wanted
    proofs = []
    keys = sorted({k for group in labels for k in group})
    keys = keys[::max(1,len(keys)//5)]+[b"absent-layered-hash.example"]
    for cut in cuts:
        for key in keys:
            for latest in (False,True):
                wire = cold.encode(store,cut,key,0,cut,latest)
                actual = cold.read(store.p,mode,store.state,cut,tree.at(cut).root,key,0,cut,latest,wire)
                expected = tuple((i,raw[i]) for i in range(cut) if key in labels[i])
                assert actual == (expected[-1:] if latest else expected)
                proofs.append(wire)
    query_cost = dag.flush(compress=compress) if dag else {}
    print(json.dumps(dict(states=states,witnesses=witnesses,proofs=[real_sha(material(v)).hexdigest() for v in proofs],
                          costs=costs,setup=setup,queries=query_cost)))


def paired(rows,keys,cuts,policy,lanes,compress,tree_catalogue,native):
    data = cbor2.dumps([rows,keys,cuts,policy,tree_catalogue,str(native) if native else None],canonical=True)
    results = {}
    for mode in (4,9):
        def invoke(symbolic):
            cmd = [sys.executable,__file__,"--worker",str(mode),str(int(symbolic)),str(lanes),str(int(compress))]
            return json.loads(subprocess.run(cmd,input=data,stdout=subprocess.PIPE,check=True).stdout)
        baseline,scheduled = invoke(False),invoke(True)
        for field in ("states","witnesses","proofs"):
            assert baseline[field] == scheduled[field],(mode,field)
        results[mode] = dict(publications=len(cuts),matched_proofs=len(baseline["proofs"]),
                             final_state=baseline["states"][-1],per_cut=scheduled["costs"],
                             all_states=real_sha(cbor2.dumps(baseline["states"],canonical=True)).hexdigest(),
                             all_query_bytes=real_sha(cbor2.dumps(baseline["proofs"],canonical=True)).hexdigest(),
                             all_transition_bytes=real_sha(cbor2.dumps(baseline["witnesses"],canonical=True)).hexdigest(),
                             setup=scheduled["setup"],queries=scheduled["queries"])
    return results


def main(a):
    if a.corpus is not None:
        from check_ct_certified_service import policy as mapped
        from source_public_sample import load
        src = load(a.corpus.read_bytes(),a.verifier,a.ct_log)
        assert src.base == 0
        rows = list(src.slice(0,a.count))
        policy = real_sha(a.wasm.read_bytes()).digest()
        keys = []
        with mapped(a.reader,a.wasm,policy) as project:
            for row in rows:
                group, = project([row])
                keys.append(group)
    else:
        assert a.count.bit_count() == 1
        names = sorted((f"layer-{i}.example".encode() for i in range(a.count)),
                       key=lambda k:real_sha(b"BRROUT01"+k).digest())
        policy = real_sha(b"synthetic original labels").digest()
        order = [int(f"{i:0{(a.count-1).bit_length()}b}"[::-1],2) for i in range(a.count)]
        keys = [[names[i]] for i in order]
        rows = [key[0] for key in keys]
    assert a.count == len(rows) and a.stride > 0
    cuts = list(range(a.stride,a.count,a.stride))+[a.count]
    result = paired(rows,keys,cuts,policy,a.lanes,a.compress,a.tree_catalogue,a.native)
    a.output.write_text(json.dumps(result,indent=2)+"\n")
    for mode,row in result.items():
        print(mode,len(row["per_cut"]),row["matched_proofs"],
              sum(v["sha_blocks"] for v in row["per_cut"]),sum(v["padded_blocks"] for v in row["per_cut"]))


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        mode,symbolic,lanes,compress = map(int,sys.argv[2:])
        worker(mode,bool(symbolic),lanes,bool(compress))
    else:
        p = argparse.ArgumentParser()
        p.add_argument("output",type=Path)
        for name in ("corpus","wasm","verifier","reader","native"):
            p.add_argument("--"+name,type=Path)
        p.add_argument("--ct-log",choices=("sabre","argon"))
        p.add_argument("--count",type=int,default=128)
        p.add_argument("--stride",type=int,default=16)
        p.add_argument("--lanes",type=int,default=8)
        p.add_argument("--compress",action="store_true")
        p.add_argument("--tree-catalogue",action="store_true")
        main(p.parse_args())
