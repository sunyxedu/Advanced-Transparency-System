"""Trace actual 4-KiB addresses of complete matched original old proofs on three standalone directory archives."""

from contextlib import closing
from collections import Counter,defaultdict
from hashlib import sha256
import os
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from bench_incidence_directory import OUT as BANKS,queries
from check_catalog_splice_source import OUT as PRIOR,collect
from check_grouped_incidence_avl import AREA
from check_signed_native_hard import raw_sides
from external_prefix_caps import decode,encode
import grouped_incidence_neighbor_query as ordered
from grouped_incidence_storage import MAGIC,Store
from incidence_storage import Reader
import incidence_query as bank
from packed_digit_runs import require
from vindex_external_audit import SourceValues


class Pages:
    def __init__(self):self.parts=defaultdict(set)

    def mark(self,file,at,n):
        if n:self.parts[file].update(range(at//4096,(at+n-1)//4096+1))

    def cost(self,files=None):
        return sum(len(v) for k,v in self.parts.items() if files is None or k in files)


class Raw:
    def __init__(self,source,meter):self.source=source;self.meter=meter

    def subroot(self,p,n):
        end=p+n
        rank=2*(end-1)-(end-1).bit_count()+n.bit_length()-1
        self.meter.mark("raw.perfect",32*rank,32)
        return self.source.subroot(p,n)

    def rows(self,p):
        self.meter.mark("raw.offsets",8*p,8)
        off=int.from_bytes(os.pread(self.source.files["offsets"].fileno(),8,8*p),"big")
        v=self.source.rows(p);self.meter.mark("raw.frames",off,4+len(v))
        return v


def measured(case,how,mode,asks,identity,roots):
    folder=AREA/"neighbors"/case if mode=="grouped" else BANKS/case
    path=(folder/("standalone-"+how+".rows") if mode=="grouped" else folder/(mode+"-"+how+".rows"))
    db=Store(case,path,identity) if mode=="grouped" else Reader(case,path,bytes.fromhex(identity))
    underlying=db.raw.source if mode=="grouped" else db.raw
    meter=Pages();raw=Raw(underlying,meter);db.raw=raw
    require(db.table is db.common,"unmatched external name file")
    old=db.table.take
    def take(at,size):
        meter.mark("directory",at,size)
        return old(at,size)
    db.table.take=take
    totals=Counter();peaks=Counter();by_kind=defaultdict(Counter)
    try:
        for e,t,key,lo,hi,last,ps,bodies,sides in asks:
            meter.parts.clear()
            if lo==hi: found=[]
            else:
                if mode=="grouped":
                    pin,v=db.snapshot(e)
                    proof,found,_=ordered.serve(pin,v,db,t,key,lo,hi,latest=last)
                    answer=ordered.read(pin,t,key,lo,hi,proof,bodies,latest=last)
                else:
                    snapshot=db.snapshot(e+1)
                    proof,found=bank.serve(db.request(key),snapshot,t,key,lo,hi,latest=last)
                    answer=bank.read(snapshot.pin,mode,t,key,lo,hi,proof,bodies,latest=last)
                require(answer==list(zip(ps,bodies,strict=True)),"different original query")
            require(found==ps,"incorrect native directory result")
            directory=meter.cost({"directory"});combined=meter.cost()
            payload=[raw.rows(p) for p in found]
            require(payload==bodies,"different original raw bytes")
            if ps:
                tree=SimpleNamespace(n=t,root=None,subroot=raw.subroot)
                # The known signed prefix digest is already held in the original question;
                # the verifier must not access extra raw cells to establish a new root.
                tree.root=roots[t]
                actual=raw_sides(tree,ps,dict(zip(ps,payload,strict=True)))
                require(actual==sides,"different original RFC multiproof")
            cost=dict(directory=directory,index_with_original_hashes=combined,complete_with_bodies_and_rfc=meter.cost())
            totals.update(cost)
            for k,v in cost.items():peaks[k]=max(peaks[k],v)
            kind="empty" if lo==hi else "miss" if not ps else "hit"
            by_kind[kind].update(cost)
    finally:
        if mode=="grouped":db.stack.close()
        else:db.close()
    return dict(mode=mode,policy=how,file_bytes=path.stat().st_size,queries=len(asks),sum_4k_pages=totals,
                peak_4k_pages=peaks,by_output=by_kind)


def run(case):
    rows,tree,dates,_,licensed,_,_=collect(case)
    signed_prefixes={t:tree.at(t).root for t in dates}
    out=AREA/"neighbors"/case
    with closing(SourceValues(PRIOR/case,existing=True)) as raw:
        asks=list(queries(rows,tree,dates,licensed,raw))
    banks=json.loads((BANKS/case/"cache.json").read_bytes())
    policy=json.loads((out/"standalone.json").read_bytes())
    def vector(r):return tuple(r[x] for x in ("fresh_posting_joins","peak_fresh_posting_joins","lookup_raw_leaf_reads"))
    picks=set()
    for m in ("fixed","frequency"):
        limit=vector(banks[m]["8"]["serving"])
        options=[(d["ordered"]["file_bytes"],k) for k,d in policy.items() if k!="explicit" and
                 all(x<=y for x,y in zip(vector(d["ordered"]["serving"]),limit))]
        picks.add(min(options)[1])
    identity=sha256(encode([MAGIC,case,True,decode((out/"pins").read_bytes())])).digest()
    arms={q:measured(case,q,"grouped",asks,identity,signed_prefixes) for q in sorted(picks)}
    for m in ("fixed","frequency"):
        arms[m]=measured(case,"8",m,asks,banks[m]["8"]["identity"],signed_prefixes)
    (out/"pages.json").write_text(json.dumps(arms,indent=2)+"\n")
    print(case,{k:r["sum_4k_pages"] for k,r in arms.items()},flush=True)


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
