"""Replay the actual archived two-, three- and four-child node bytes with publisher-only SHA-256 prefix caches."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from time import process_time

from check_four_slot_workloads import OUT as ARCHIVES
from four_slot_archive import reload
from flat_sha_midstate import PrefixPool, blocks, native_header, padded
import raw_sha_opening as engine


OUT=Path("tmp/flat-sha-publisher-2026-11-23")


class ActivePrefixes:
    """A CV remains available as long as a currently live fork contains that complete literal prefix."""
    def __init__(self,archive,*,selective=False):
        self.ar=archive
        self.selective=selective
        self.live={}
        self.attached={}
        self.history=set()
        self.cache={}
        self.work=Counter()
        self.bytes=0
        self.max_count=self.max_bytes=0
        self.rehydrated=0

    def message(self,node):
        spec,content=self.ar.nodes[node]
        if spec is None:
            key,head=content
            return 1,b"BMLEAF01"+key.to_bytes(32,"big")+head.encode()[1:]
        return len(content),native_header(spec,self.ar.layout)+b"".join(self.ar.hashes[i] for i in content)

    def change(self,root,before,pool,global_cost,original):
        todo=[(root,False)] if root else []
        while todo:
            node,ending=todo.pop()
            spec,children=self.ar.nodes[node]
            if not ending:
                if node in self.live:
                    self.live[node]+=1
                    continue
                self.live[node]=1
                todo.append((node,True))
                if spec is not None:
                    todo.extend((v,False) for v in reversed(children))
                continue
            m,raw=self.message(node)
            msg=padded(raw);count=len(msg)//64
            old=node in self.history
            at=0;cv=engine.IV;cost=0
            held=[]
            last_proper=count-1
            if self.selective:
                # Only boundaries before a full changing child can help a later same-format update. The
                # existing native leaf contains its strictly advancing position before its first boundary.
                last_proper=0 if m==1 else (len(raw)-32)//64
            for i in range(1,last_proper+1):
                key=msg[:64*i]
                if key not in self.cache:
                    if old:
                        # Its completed digest already exists in the historical archive. Never buy a missing
                        # midstate only to refill a retired node's auxiliary cache.
                        continue
                    cv=engine.segment(cv,at,msg[64*at:64*i],final=False)
                    cost+=i-at
                    self.cache[key]=[cv,0];self.bytes+=len(key)+32
                self.cache[key][1]+=1
                held.append(key)
                cv=self.cache[key][0];at=i
            self.attached[node]=held
            if not old:
                h=engine.segment(cv,at,msg[64*at:],final=False)
                cost+=count-at
                assert h==self.ar.hashes[node]
                if pool is not None:
                    p=pool.compressions
                    assert pool.digest(raw)==h
                    global_cost[m]+=pool.compressions-p
                    original[m]+=blocks(len(raw))
                self.history.add(node)
            else:
                self.rehydrated+=cost
            self.work[m]+=cost
        self.max_count=max(self.max_count,len(self.cache))
        self.max_bytes=max(self.max_bytes,self.bytes)
        todo=[before] if before else []
        while todo:
            node=todo.pop()
            self.live[node]-=1
            if self.live[node]:
                continue
            del self.live[node]
            spec,children=self.ar.nodes[node]
            if spec is not None:
                todo.extend(children)
            for key in self.attached.pop(node):
                self.cache[key][1]-=1
                if self.cache[key][1]==0:
                    self.bytes-=len(key)+32;del self.cache[key]


def run(path):
    begin=process_time()
    old=json.loads((path/"measured.json").read_bytes())
    packet=(path/"directory").read_bytes()
    assert sha256(packet).hexdigest()==old["archive_digest"]
    ar=reload(packet)
    assert sha256(b"".join(ar.hashes[k] for k in ar.roots)).hexdigest()==old["roots_digest"]
    current=ActivePrefixes(ar)
    narrow=ActivePrefixes(ar,selective=True)
    pool=PrefixPool()
    counted=Counter();shared=Counter()
    for a,b in zip(ar.roots,ar.roots[1:]):
        current.change(b,a,pool,shared,counted)
        narrow.change(b,a,None,None,None)
    plain=sum(counted.values())
    # The comparison charges exactly the same distinct ordinary nodes and original proofs.
    assert plain==old["cached_sha_blocks"] and len(current.history)==len(ar.nodes)-1
    assert all(shared[k]<=current.work[k] for k in shared)
    return dict(raw=old["raw"],signed_size=old["signed_size"],native_source=old["original_native"],
                address=old["axis"],layout=old["mode"],roots=old["roots_digest"],archive=old["archive_digest"],
                count=old["releases"],original_blocks=plain,live_blocks=sum(current.work.values()),
                across_history_blocks=sum(shared.values()),per_arity_full=dict(counted),
                per_arity_live=dict(current.work),per_arity_across_history=dict(shared),
                live_peak_cvs=current.max_count,live_peak_literal_keys_plus_cvs=current.max_bytes,
                live_final_cvs=len(current.cache),live_rehydration_blocks=current.rehydrated,
                selective_blocks=sum(narrow.work.values()),selective_peak_cvs=narrow.max_count,
                selective_final_cvs=len(narrow.cache),selective_peak_literal_keys_plus_cvs=narrow.max_bytes,
                all_history_cvs=pool.peak_count,all_history_literal_keys_plus_cvs=pool.peak_bytes,
                original_archive_bytes=len(packet),point_proof_bytes=old["mean_point_bytes"],
                point_checks=old["point_samples"]+old["checked_historical_positives"],cpu=process_time()-begin)


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("go0","sabre32","argon32"))
    p.add_argument("--modes",nargs="+",default=["binary","radix4","paired","future-flat","future-binary",
                                                "future-best","early-best","half-best"])
    p.add_argument("--axes",nargs="+",default=["hash","lex"])
    args=p.parse_args()
    OUT.mkdir(exist_ok=True,parents=True)
    if not engine.LIB.exists():
        engine.build()
    summary={}
    for axis in args.axes:
        for mode in args.modes:
            label=axis+"-"+mode
            summary[label]=run(ARCHIVES/args.case/label)
            d=summary[label]
            print(args.case,label,d["original_blocks"],d["live_blocks"],d["across_history_blocks"],flush=True)
            (OUT/(args.case+"-four.json")).write_text(json.dumps(summary,indent=2)+"\n")
