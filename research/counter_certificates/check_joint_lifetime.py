"""Verify tight joint map/posting space, original range openness, and a detached response path without posting digest sources."""

import argparse
from collections import Counter
import json
from pathlib import Path
from time import process_time

from check_version_page_service import load, verify_service
from check_vindex_lifetime_cache import AREA, RAW, prices
from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import _calendar, missing_counts
from packed_digit_runs import require
from posting_lifetime_plan import PostingPlan
from rank_page_cover import Directory, split_size
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common, write_map
from vindex_external_audit import U64, indexed_window, verify_lookup
from vindex_joint_lifetime import JointReader, write_posting_cache, write_posting_routes
from vindex_lifetime_cache import native_lifetimes, write_cache


def force_original_windows():
    from bisect import bisect_left
    checked = 0
    for n in range(1,65):
        for initial in (0,2):
            ps = [initial+3*i for i in range(n)]
            raw_end = ps[-1]+2
            d = Directory(TreeHash,True)
            for p in ps:
                d.append_leaf(TreeHash.leaf(U64.pack(p)))
            tree=d.at(n)
            def forced(start,width,sibling,side):
                # Keep the outer guard on the side of the sibling away from the wanted hash.
                boundary_rank = sibling if side=="right" else sibling+1
                high = ps[boundary_rank] if boundary_rank<n else raw_end
                proof=indexed_window(n,0,high,True,lambda x:bisect_left(ps,x),ps.__getitem__,
                                     lambda a,b:tuple(ps[a:b]),tree.subroot)
                require(tree.subroot(start,width) in proof.hidden,"genuine guarded window failed to expose subtree")
                return int(high==0)
            pending=[(0,n)]
            zero=0
            while pending:
                a,k=pending.pop()
                if k==1:
                    continue
                left=split_size(k)
                mid=a+left
                zero+=forced(a,left,mid,"left")
                zero+=forced(mid,k-left,mid-1,"right")
                pending.extend(((a,left),(mid,k-left)))
                checked+=2
            require(zero<=int(initial==0),"more than the leftmost guard needed a zero upper bound")
    return checked


def split_price(parts, maximum, epochs):
    # Reuse grouped lifetimes so a separate constant per-role cap also gets its exact optimum.
    tables = []
    for periods in parts:
        weights={k:-v for k,v in Counter(periods).items()}
        tables.append([-_calendar(weights,[b]*epochs,())[0] for b in range(maximum+1)])
    return min((tables[0][b]+tables[1][maximum-b],b) for b in range(maximum+1))


def case_run(case):
    folder=AREA/case/"joint"
    folder.mkdir(parents=True,exist_ok=True)
    lit=folder/"literal"
    lit.mkdir(exist_ok=True)
    src,dates,raw_rows,raw,by_key,signed_size,roots=load(case)
    for name in ("keys","positions"):
        link=lit/name
        if not link.exists():
            link.hardlink_to((src/name).resolve())
    require({p.name for p in lit.iterdir()}=={"keys","positions"},"detached source exposes historical digest tables")
    plan=NativePlan(src)
    require(plan.roots==roots,"different historical map pins")
    start=process_time()
    pins,rows,map_periods=native_lifetimes(plan)
    posts=PostingPlan(plan)
    require(set(plan.hashes).isdisjoint(posts.hashes),"map and posting native terms unexpectedly alias")
    # Raw is a separate, charged unchanged serving tier in this particular data-layout comparison.
    native=set(plan.hashes)|set(posts.hashes)
    with (RAW/case/"raw.perfect").open("rb") as f:
        while chunk:=f.read(32*8192):
            require(all(chunk[i:i+32] not in native for i in range(0,len(chunk),32)),"raw already supplies a charged digest")
    require(native.isdisjoint(raw.at(t).root for t in dates),"published raw root overlaps a charged word")
    prepare=process_time()-start
    periods=map_periods+posts.periods
    active=missing_counts(periods,bytearray(len(periods)),len(dates))
    base=write_common(plan,folder/"common",posting_values=False)
    routing=write_map(plan,folder/"rank-derived","rank",leaf_hashes=False,proper_hashes=False)
    post_routes=write_posting_routes(plan,posts,folder/"post-routes")
    overhead=sum(base.values())+sum(routing.values())+sum(post_routes.values())+sum((lit/n).stat().st_size for n in ("keys","positions"))
    old=json.loads((AREA/case/"frontier.json").read_bytes())
    split=split_price((map_periods,posts.periods),64,len(dates))
    result=dict(epochs=len(dates),rows=len(raw_rows),signed_size=signed_size,plan_seconds=prepare,
                directory_candidates=len(map_periods),distinct_posting_words=len(posts.hashes),pinned=len(pins),
                physical_perfect_occurrences=len(posts.perfect_ids),distinct_perfect=posts.perfect_unique,
                nonperfect_at_issued_versions=len(posts.suffix_ids),distinct_nonperfect=len(posts.hashes)-posts.perfect_unique,
                fully_routed_base_bytes=overhead,post_routes_bytes=sum(post_routes.values()),original_full_index=old["full_rank_index_bytes"],
                separate_constant_caps_at_64=dict(words=split[0],map_cap=split[1],post_cap=64-split[1]),
                original_raw_archive=old["original_raw_archive"],profiles={})
    for tag,budgets in (("64",[64]*len(dates)),("quarter",[n//4 for n in active])):
        report,mask,snap=prices(periods,budgets)
        for strategy,flags in (("selected",mask),("snapshots",snap)):
            prefix=tag+"-"+strategy
            mflags,pflags=flags[:len(rows)],flags[len(rows):]
            m=write_cache(plan,folder/prefix,pins,rows,mflags)
            p=write_posting_cache(plan,posts,folder/(prefix+"-posts"),pflags)
            cost=overhead+sum(m.values())+sum(p.values())
            stats=dict(bytes=cost,map_paid=sum(mflags),posting_paid=sum(pflags))
            loads=missing_counts(periods,flags,len(dates))
            db=JointReader(folder,lit,prefix,mapped=True)
            try:
                checked=[]
                for t in sorted({1,len(dates)//2 or 1,len(dates)}):
                    tic=process_time()
                    root=db.restore(t)
                    cpu=process_time()-tic
                    require(root==roots[t] and db.hash_calls+db.post_hashes==loads[t-1] and
                            all(plan.hashes[i]==h for i,h in db.memo.items()) and
                            all(posts.hashes[i]==h for i,h in db.post_memo.items()),
                            "physically restored map and posting terms violate the original combined budget")
                    checked.append(dict(epoch=t,native_cpu=cpu,work=[db.hash_calls,db.post_hashes],
                                        sha_blocks=db.sha_blocks+db.post_blocks,io=db.reads()))
                stats["restored"]=checked
                if tag=="64" and strategy=="selected":
                    stats["stock"]=verify_service(case,db,db,dates,roots,raw_rows,raw,by_key,RAW/case)
            finally:
                db.close()
            report[strategy]=stats
        result["profiles"][tag]=report
    require(result["profiles"]["64"]["digest_words"]<=split[0],"separate constant caps beat joint exact optimum")
    (folder/"frontier.json").write_text(json.dumps(result,indent=2)+"\n")
    print(case,[(k,v["digest_words"],v["snap_words"]) for k,v in result["profiles"].items()],split,flush=True)


if __name__=="__main__":
    cli=argparse.ArgumentParser()
    cli.add_argument("case",choices=("windows","go","go49152","argon","sabre"))
    case=cli.parse_args().case
    if case=="windows":
        print(force_original_windows(),"actual opaque subtree obligations")
    else:
        case_run(case)
