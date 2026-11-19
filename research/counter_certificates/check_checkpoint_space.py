"""Measure live Python index allocations and verify the complete inventory over a shared signed raw store."""

import argparse
from base64 import b64decode
import gc
from hashlib import sha256
import json
import multiprocessing
from pathlib import Path
import platform
from random import Random
import subprocess
import sys
import tracemalloc

from check_ct_certified_service import policy
import checkpoint_buffer as cb
import checkpoint_manifest as cm
import checkpoint_service as svc
import checkpoint_shared_cut as cut
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory
import single_posting_merkle as merkle


NAMES = {4:"compact-joint",5:"bucket-buffered",6:"bucket-binary"}


def inventory(model,occurrences):
    roots,ends = [],[]
    branches = links = upper_pending = buckets = base_keys = terminal_pending = 0
    if model.mode == 4:
        ends = list(model.index.ends.values())
        stack = [model.index.joint.node] if model.index.joint.node else []
        while stack:
            n = stack.pop()
            if type(n) is merkle.Branch:
                branches += 1
                links += 2
                stack.extend((n.left,n.right))
            else:
                base_keys += 1
    else:
        stack = [model.index.top] if model.index.top else []
        while stack:
            n = stack.pop()
            if type(n) is cut.Page:
                branches += 1
                links += len(n.table.edges)
                stack.extend(n.table.edges.values())
                upper_pending += len(n.rows)
                roots.extend(h for _,h in n.rows)
            else:
                buckets += 1
                base_keys += len(n.store.entries)
                ends.extend(n.store.ends.values())
                for f in n.store.fragments:
                    terminal_pending += len(f)
                    roots.extend(h for _,h in f)
    roots.extend(end.top.history for end in ends)
    assert sum(n.ref.count for n in roots) == occurrences
    distinct, stack = set(), list(roots)
    atom = fork = payload_bytes = 0
    while stack:
        n = stack.pop()
        if n.ref.root in distinct:
            continue
        distinct.add(n.ref.root)
        if n.ref.count == 1:
            atom += 1
            payload_bytes += 8  # original raw hash is available by ordinal in the common RFC store
        else:
            fork += 1
            payload_bytes += sum(len(cb.compact_ref(v.ref)) for v in n.children)
            stack.extend(n.children)
    return dict(spatial_branches=branches, child_links=links, buckets=buckets, base_keys=base_keys,
                upper_pending=upper_pending, terminal_pending=terminal_pending, read_forest_roots=len(roots),
                logical_history_forks=occurrences-len(roots), unique_read_atoms=atom, unique_read_forks=fork,
                reachable_history_key_and_payload_bytes=payload_bytes+32*len(distinct),
                terminal_inputs=sum(t.manager.count for t in ends),
                actually_retained_terminal_parts=sum(len(t.nodes)-1 for t in ends),
                current_terminal_tree_parts=sum(2*t.manager.count-1 for t in ends))


def run_child(mode,policy_hash,raw,labels,leaves,tree,expected_path,target):
    gc.collect()
    tracemalloc.start()
    model = svc.Archive(mode,policy_hash,Random(0x4e504c47),raw_view=(tree,raw))
    snapshots, total = [],0
    cuts={len(raw),16*((len(raw)//2)//16),16*((len(raw)//4)//16)}
    for i in range(0,len(raw),16):
        batch=labels[i:i+16]
        m,rows=cm.from_leaves(policy_hash,i,leaves[i:i+16],batch)
        tape, statement=model.ingest(m,rows,m.statement())
        total += sum(len(set(keys)) for keys in batch)
        if i+16 == len(raw):
            assert statement == expected_path.read_bytes()
        del tape,statement,m,rows,batch
        if i+16 in cuts:
            gc.collect()
            used,high=tracemalloc.get_traced_memory()
            snapshots.append(dict(size=i+16,live_traced_bytes=used,peak_traced_bytes=high))
    tracemalloc.stop()
    result=dict(mode=mode,snapshots=snapshots,root=model.state.mapping.hex(),incidences=total,
                inventory=inventory(model,total))
    target.write_text(json.dumps(result,indent=2)+"\n")


def check(a):
    data = a.corpus.read_bytes()
    verify=([sys.executable,a.verifier,"verify-prefix","--log",a.ct_log] if a.ct else [a.verifier,"verify-prefix"])
    subprocess.run(verify,input=data,check=True,capture_output=True)
    work=json.loads((a.work/"work.json").read_bytes())
    assert work["corpus"]==sha256(data).hexdigest()
    raw=[b64decode(s,validate=True) for s in json.loads(data)["Texts"]]
    assert len(raw)==work["to_raw"] and len(raw)%16==0
    tree, leaves=Directory(TreeHash,True),[]
    for r in raw:
        leaves.append(TreeHash.leaf(r))
        tree.append_leaf(leaves[-1])
    mapper=sha256(a.wasm.read_bytes()).digest()
    assert mapper.hex()==work["mapper"] and tree.root().hex()==work["raw_root"]
    labels=[]
    with policy(a.reader,a.wasm,mapper) as project:
        for i in range(0,len(raw),256):
            labels.extend(project(raw[i:i+256]))
    a.output.mkdir(parents=True,exist_ok=True)
    context=multiprocessing.get_context("fork")
    results={}
    for mode,name in NAMES.items():
        dest=a.output/(name+".json")
        expected=a.work/f"block-{len(raw)-16}"/(name+".expected")
        proc=context.Process(target=run_child,args=(mode,mapper,raw,labels,leaves,tree,expected,dest))
        proc.start()
        proc.join()
        assert proc.exitcode==0, f"space check failed for {name}"
        results[name]=json.loads(dest.read_bytes())
        print(name,results[name]["snapshots"][-1],flush=True)
    assert len({v["incidences"] for v in results.values()})==1
    report=dict(corpus=work["corpus"],rows=len(raw),raw_bytes=sum(map(len,raw)),python=platform.python_version(),
                raw_digest_slots=sum(len(level) for level in tree.layers),key_count=len({k for row in labels for k in row}),
                accounting="allocations after fork; shared original bytes, leaf hashes, RFC tree, labels and code excluded; outputs released",
                results=results)
    (a.output/"space.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    for name in ("verifier","corpus","reader","wasm","work","output"):
        p.add_argument(name,type=Path)
    p.add_argument("--ct",action="store_true")
    p.add_argument("--ct-log",choices=("argon","sabre"),default="argon")
    check(p.parse_args())
