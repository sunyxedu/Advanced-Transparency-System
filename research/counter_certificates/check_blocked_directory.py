"""Check the full spatial, transient and paged history relation against independent original records."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random

import balanced_history as balanced
import blocked_directory as direct
import blocked_posting_archive as archive
import blocked_postings as bp
from check_ct_certified_service import policy
from check_vindex_history import rejected
import checkpoint_manifest as cm
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from rfc_catalog_query import consistency_path,verify_consistency
from source_public_sample import load


def persistent(arc,truth,hashes):
    table=defaultdict(list)
    stack=[arc.top]
    while stack:
        n=stack.pop()
        if n.rank:
            for k,h in n.local.rows:table[k].append(h)
            stack.extend(v for _,v in n.children)
        else:
            for k,h in n.store.ends.items():table[k].append(h)
            for part in n.store.fragments:
                for k,h in part:table[k].append(h)
    total=pages=bytes_=live=0
    for k,heads in table.items():
        seen=[]
        for h in heads:
            live+=1
            value=h.data
            saved=archive.freeze(arc.p.page_size,value)
            copy=archive.restore(arc.p.page_size,h.ref,saved,hashes.__getitem__)
            assert copy.descriptor==value.descriptor
            bytes_+=len(saved)
            if value.center:pages+=value.center.summary.pages
            pieces=[]
            def leaves(t):
                if t.positions is not None:pieces.extend(t.positions)
                else:
                    for child in t.children:leaves(child)
            if value.left:pieces.extend(value.left.positions())
            if value.center:leaves(value.center)
            if value.right:pieces.extend(value.right.positions())
            assert len(pieces)==h.ref.count
            total+=len(pieces)
            seen.extend(pieces)
        assert sorted(seen)==truth[k]
    assert set(table)==set(truth) and pages<=2*total//arc.p.page_size
    return dict(associations=total,pages=pages,live_histories=live,stored_history_bytes=bytes_,distinct=len(truth))


def exercise(raw,labels,base,cap,batch,raw_tree=None,shapes=True):
    hashes={i:TreeHash.leaf(v) for i,v in enumerate(raw,base)}
    record=lambda i:raw[i-base]
    p=direct.Profile(cap,hashes.__getitem__,shapes=shapes)
    verifier=direct.Profile(cap,shapes=shapes)
    model=direct.Archive(p,Random(822))
    expected=balanced.EMPTY
    truth=defaultdict(list)
    queries=partials=seal_rows=merge_count=0
    for begin in range(base,base+len(raw),batch):
        end=min(base+len(raw),begin+batch)
        mapped=labels[begin-base:end-base]
        m,_=cm.make(bytes(32),begin,raw[begin-base:end-base],mapped)
        positions=defaultdict(list)
        for i,keys in enumerate(mapped,begin):
            for name in set(keys):
                k=route(name)
                truth[k].append(i)
                positions[k].append(i)
        ranks=tuple(tuple(positions[k]) for k,_ in m.rows)
        leaves=tuple(hashes[i] for i in range(begin,end))
        rows=direct.receive(p,m,leaves,ranks)
        asserted=direct.receive(verifier,m,leaves,ranks)
        op=model.add(rows)
        def merges(w):
            if w is None: return ()
            if isinstance(w,balanced.LeafStep):
                return () if w.change is None else w.change.merges
            parts=list(w.change.merges) if isinstance(w.change,direct.Release) else []
            for c in w.calls: parts.extend(merges(c))
            return parts
        if shapes:
            for merge in merges(op):
                merge_count+=1
                seal_rows+=sum(len(rows) for _,rows in merge.fragments)
        expected=balanced.verify(verifier,expected,[(k,n.ref) for k,n in asserted],op)
        assert expected==model.root
        if rows and begin%3==0:
            rejected(direct.receive,verifier,m,leaves,ranks[:-1])
        if end<base+len(raw) and begin%3!=base%3:continue
        names=sorted(set(positions)|{0})
        for k in names[::max(1,len(names)//8)]:
            for lo,hi in ((base,end),((begin+base)//2,begin),(begin,end),(end,end)):
                if raw_tree:
                    verify_consistency(hi,end,raw_tree.at(hi).root,raw_tree.at(end).root,consistency_path(raw_tree.at(end),hi))
                for latest in (False,True):
                    pkt=model.open_window(k,lo,hi,latest,record)
                    got=direct.read_window(verifier,expected,k,lo,hi,latest,pkt)
                    want=tuple((i,record(i)) for i in truth.get(k,()) if lo<=i<hi)
                    assert got==(want[-1:] if latest else want)
                    queries+=1
                    partials+=sum(isinstance(e[0],bp.Opening) for e in pkt.mixed)
    metrics=persistent(model,truth,hashes)
    if shapes: assert seal_rows<=metrics["associations"]
    return dict(fragment_shapes=shapes,principal_merges=merge_count,rows_opened_to_seal=seal_rows,raw=len(raw),page_size=cap,batch=batch,queries=queries,mixed_capsules=partials,**metrics)


def main(a):
    if a.corpus:
        src=load(a.corpus.read_bytes(),a.verifier,a.ct_log)
        with policy(a.reader,a.wasm,sha256(a.wasm.read_bytes()).digest()) as project:
            labels=[]
            for i in range(0,len(src.rows),256):labels.extend(project(src.rows[i:i+256]))
        return exercise(src.rows,labels,src.base,a.page_size,a.batch,src.tree,not a.two_stacks)
    rng=Random(1443)
    names=[f"key-{j}".encode() for j in range(128)]
    raw=[i.to_bytes(4,"big") for i in range(2000)]
    labels=[[*names[:2],*rng.sample(names[2:],rng.randrange(12))] for _ in raw]
    return exercise(raw,labels,0,a.page_size,a.batch,shapes=not a.two_stacks)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    for f in ("verifier","corpus","reader","wasm"):
        p.add_argument("--"+f,type=Path)
    p.add_argument("--ct-log",choices=("argon","sabre"))
    p.add_argument("--two-stacks",action="store_true")
    p.add_argument("--page-size",type=int,default=16)
    p.add_argument("--batch",type=int,default=13)
    opts=p.parse_args()
    if opts.corpus and any(v is None for v in (opts.verifier,opts.reader,opts.wasm)):p.error("the original policy and verifier are required")
    print(json.dumps(main(opts),indent=2))
