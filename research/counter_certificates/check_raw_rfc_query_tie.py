"""Equal-word query-friendly original RFC caches, the all-perfect-interiors control and a forced bad example."""

from itertools import combinations,product
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from check_raw_rfc_lifetime_service import AREA,RAW,certificate,physical
from check_version_page_service import load
from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import Store,write,write_two_prefixes
from raw_rfc_query_tie import select
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency


def raw_files(folder,records):
    with (folder/"raw.frames").open("wb") as f,(folder/"raw.offsets").open("wb") as d:
        for item in records:
            d.write(f.tell().to_bytes(8,"big"));f.write(len(item).to_bytes(4,"big")+item)


def legal_components():
    source=Directory(TreeHash,True)
    for i in range(192):source.append_leaf(TreeHash.leaf(i.to_bytes(2,"big")))
    largest=[0,0]
    for n in range(1,193):
        class Measure:
            def __init__(self):self.n=n;self.leaves=0
            def subroot(self,a,w):
                # Native perfect components of any nonperfect suffix have distinct heights.
                self.leaves+=w%2
                return source.at(n).subroot(a,w)
        for p in range(n):
            q=Measure();inclusion_path(q,p);largest[0]=max(largest[0],q.leaves)
        for first in range(n+1):
            q=Measure();consistency_path(q,first);largest[1]=max(largest[1],q.leaves)
    require(largest==[2,3],"incorrect raw-primitive single-query bound")
    return largest


def finite():
    verified=0
    for records,dates in [([b"x"]*11,[7,8,11]),([bytes([i]) for i in range(7)],[2,3,5,7]),
                          ([b"a",b"b",b"a",b"b",b"b",b"a",b"a"],[1,3,6,7])]:
        p=RawPlan(records,dates);E=len(dates)
        permanent=[i for group in p.perfect_groups.values() for i in group]
        paid_leaf=sum(p.span_size(i)==1 for i in permanent)
        for cap in [*product(range(3),repeat=E),*[(i,)*E for i in range(paid_leaf+1)]]:
            orig=p.solve(cap);tied=select(p,cap,orig)
            held_tail={i for i in orig.kept if i>=p.perfect_count}
            k=len(orig.kept)-len(held_tail)
            minimum=min(sum(p.span_size(i)>1 for i in set(permanent)-set(candidate))
                        for candidate in combinations(permanent,k)
                        if all(a<=b for a,b in zip(p.active_counts(held_tail|set(candidate)),cap,strict=True)))
            require(tied.expensive_omitted==minimum,"incorrect secondary optimum")
            if len(set(cap))==1 and cap[0]<=paid_leaf:
                require(minimum<=max(tied.missing_nonperfect),"uniform frontier failed")
            verified+=1
    m=32
    records=[str(i).encode() for i in range(2*m)];dates=[m,2*m]
    p=RawPlan(records,dates)
    cap=[0,2*m-1];best=p.solve(cap);tie=select(p,cap,best)
    tree=Directory(TreeHash,True)
    for b in records:tree.append_leaf(TreeHash.leaf(b))
    with TemporaryDirectory() as z:
        loc=Path(z);raw_files(loc,records);file=loc/"tied";write_two_prefixes(p,tie.kept,file)
        r=Store(loc,file,dates,p.roots)
        try:
            actual=inclusion_path(r.cut(1),0)
            verify_inclusion(2*m,0,TreeHash.leaf(records[0]),p.roots[1],actual)
            require(actual==inclusion_path(tree.at(2*m),0) and r.work["leaf_hashes"]+r.work["join_hashes"]==2*m-1
                    and len(best.kept)==2*m-2,"not the mandatory recalc on a free old left root")
        finally:r.close()
    return dict(exact_secondary_checks=verified,power_m=m,forced_words=len(best.kept),
                forced_fresh_native_hashes=2*m-1,maximum_direct_leaf_components=legal_components())


def run(case):
    _,dates,rows,raw,_,_,_=load(case);p=RawPlan(rows,dates);out=AREA/case;N=len(dates)
    fees=json.loads((out/"report.json").read_bytes());existing=json.loads((out/"arithmetic.json").read_bytes())
    active=p.active_counts();eligible={i for ids in p.perfect_groups.values() for i in ids}
    leaf_count=sum(p.span_size(i)==1 for i in eligible)
    internal={i for i in eligible if p.span_size(i)>1}
    compare=existing["matched_dense_subset"]["serialized_proofs_sha256"]
    subset=set(existing["date_subset_for_large_cap"])
    samples={0,N//2,N-1}
    report={}
    for label,cap in [("16",[16]*N),("1024",[1024]*N),("eighth",[a//8 for a in active]),
                      ("all-leaf-budget",[leaf_count]*N),("asymmetric",[0 if t%17==0 else 241+t%23 for t in range(N)]),
                      ("all-interiors",None)]:
        if cap is None:
            saved=internal;missing=p.active_counts(saved);bad=0
            nonperfect=p.active_counts(eligible);pricing={}
        else:
            previous=p.solve(cap);tied=select(p,cap,previous)
            saved,missing,bad=tied.kept,tied.missing,tied.expensive_omitted;nonperfect=tied.missing_nonperfect
            pricing=certificate(p,saved,previous.certificate,cap)
            if len(set(cap))==1 and cap[0]<=leaf_count:
                require(bad<=max(nonperfect),"violated uniform raw service bound")
        file=out/("query-"+label+".cache")
        disk=write_two_prefixes(p,saved,file)
        db=Store(RAW/case,file,dates,p.roots)
        try:response=physical(db,p,raw,rows,missing,samples,at_epochs=subset,
                              query_limits=lambda i,op:3*bad+nonperfect[i]+(2 if op=="inclusion" else 3))
        finally:db.close()
        require(response["serialized_proofs_sha256"]==compare,"different native service at same word budget")
        report[label]=dict(**pricing,**disk,**response,max_omitted_perfect_interiors=bad,
                           maximum_snapshot_hashes=max(missing),max_native_right_misses=max(nonperfect),
                           complete_standalone_bytes=disk["file_bytes"]+fees["raw_file_bytes"]["frames"]+
                           fees["raw_file_bytes"]["offsets"]+fees["external"]["standalone_context_bytes"])
        print(case,label,len(saved),bad,response["normal_entry_points"]["inclusion"]["hashes"]["maximum"],
              response["normal_entry_points"]["consistency"]["hashes"]["maximum"],flush=True)
    (out/"query-ties.json").write_text(json.dumps(report,indent=2)+"\n")


if __name__=="__main__":
    for name in sys.argv[1:]:
        if name=="--finite":print(json.dumps(finite()),flush=True)
        else:run(name)
