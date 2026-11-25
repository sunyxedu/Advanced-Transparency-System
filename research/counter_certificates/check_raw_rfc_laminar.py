"""Independent native expression trees, calendar duals, actual repeated inputs and witness tampering."""

from hashlib import sha256
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
import json

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from raw_rfc_lifetimes import RawPlan
from raw_rfc_lifetime_store import Store,write
from rfc_catalog_query import inclusion_path,consistency_path,verify_inclusion,verify_consistency
from vindex_dated_storage import _Sections
from raw_rfc_lifetime_store import MAGIC


def independent(rows,dates):
    sets=[];roots=[];inputs={}
    for n in dates:
        seen=set()
        def visit(start,w):
            if w==1:data=b"\0"+rows[start]
            else:
                k=1
                while 2*k<w:k*=2
                data=b"\1"+visit(start,k)+visit(start+k,w-k)
            h=sha256(data).digest()
            require(inputs.setdefault(h,data)==data,"unequal native preimages")
            seen.add(h);return h
        roots.append(visit(0,n));sets.append(seen)
    known=set(roots)
    return roots,[x-known for x in sets],inputs


def exhaustive(rows,dates,panels):
    p=RawPlan(rows,dates);roots,at,inputs=independent(rows,dates)
    require(p.roots==roots,"wrong native roots")
    terms=list(p.native_terms())
    recovered=[set() for _ in dates]
    for i,h,a,b,runs in terms:
        require(p.preimage(i,rows)==inputs[h],"wrong actual raw preimage")
        children=p.operands(i)
        require((not children)==(p.span_size(i)==1) and
                (not children or (sum(p.span_size(j) for j in children)==p.span_size(i) and
                 TreeHash.join(*(p.values[j] for j in children))==h)),"wrong canonical native operands")
        if i in p.pin_ids:continue
        for a,b in runs:
            for t in range(a,b+1):recovered[t].add(h)
    require(recovered==at,"non-faithful original content supports")
    ids={h:i for i,h in enumerate(set().union(*at))}
    active=[sum(1<<ids[h] for h in values) for values in at]
    for caps in panels:
        solution=p.solve(caps,method="flow")
        available=[m for m in range(1<<len(ids)) if all((s&~m).bit_count()<=x for s,x in zip(active,caps,strict=True))]
        best=min(m.bit_count() for m in available)
        dual=max((len(set().union(*(at[i] for i in range(len(dates)) if mask&(1<<i))))
                  -sum(caps[i] for i in range(len(dates)) if mask&(1<<i))) for mask in range(1<<len(dates)))
        require(best==dual==len(solution.kept)==len(p.solve(caps).kept)==len(p.solve(caps,method="sweep").kept),"incorrect original primal or date certificate")
        require(len(set().union(*(at[i] for i in solution.certificate)))-sum(caps[i] for i in solution.certificate)==best,
                "bad explicit certificate")
    return len(panels)


def repeated_physical():
    records=[b"the same original record"]*11;dates=[7,8,11]
    p=RawPlan(records,dates);roots,sets,_=independent(records,dates)
    nonconvex=[(i,r) for i,_,a,_,r in p.native_terms() if a is None and i not in p.pin_ids]
    require(len(nonconvex)==1 and nonconvex[0][1]==((0,0),(2,2)),"expected noninterval native 3-leaf suffix")
    caps=list(map(len,sets));z=p.solve(caps)
    require(not z.kept,"a fake interval hull charges a nonexistent middle-date value")
    from lifetime_cache_frontier import minimum_cache
    hull=[(rs[0][0],rs[-1][1]) for i,_,_,_,rs in p.native_terms() if i not in p.pin_ids]
    require(sum(minimum_cache(hull,caps))==1,"convex-hull falsification missing")
    truth=Directory(TreeHash,True)
    for r in records:truth.append_leaf(TreeHash.leaf(r))
    queries=0
    with TemporaryDirectory() as tmp:
        home=Path(tmp)
        with (home/"raw.frames").open("wb") as frames,(home/"raw.offsets").open("wb") as offsets:
            for r in records:
                offsets.write(frames.tell().to_bytes(8,"big"));frames.write(len(r).to_bytes(4,"big")+r)
        for name,bs in [("none",caps),("all",[0,0,0]),("mixed",[1,2,1])]:
            sol=p.solve(bs);path=home/name;write(p,sol.kept,path)
            reader=Store(home,path,dates,roots)
            try:
                for i,n in enumerate(dates):
                    cut=reader.cut(i);reader.reset();require(cut.restore()==roots[i],"bad repeated full restoration")
                    require(reader.work["leaf_hashes"]+reader.work["join_hashes"]==sol.missing[i],
                            "forfeited genuine repeated value sharing")
                    for pos in range(n):
                        reader.reset();proof=inclusion_path(cut,pos)
                        require(proof==inclusion_path(truth.at(n),pos),"wrong original occurrence path")
                        verify_inclusion(n,pos,TreeHash.leaf(records[pos]),roots[i],proof);queries+=1
                    for before in range(n+1):
                        reader.reset();proof=consistency_path(cut,before)
                        require(proof==consistency_path(truth.at(n),before),"wrong original consistency history")
                        verify_consistency(before,n,truth.at(before).root,roots[i],proof);queries+=1
            finally:reader.close()
        # Both old sizes use the same nonperfect digest and detect corruption of the same physical word.
        path=home/"all";ids=sorted(p.solve([0,0,0]).kept)
        table=_Sections(path,(MAGIC,),mapped=True)
        try:offset=table.tables["words"][0]+32*ids.index(nonconvex[0][0])
        finally:table.close()
        with path.open("r+b") as file:
            file.seek(offset);value=file.read(1);file.seek(offset);file.write(bytes([value[0]^1]))
        reader=Store(home,path,dates,roots)
        try:
            for i in (0,2):
                reader.reset()
                try:verify_inclusion(dates[i],0,TreeHash.leaf(records[0]),roots[i],inclusion_path(reader.cut(i),0))
                except ValueError: pass
                else:raise ValueError("accepted altered genuinely repeated historical suffix")
        finally:reader.close()
        require(not (home/"raw.perfect").exists(),"hidden original dense archive")
    # The extra two arbitrary intervals overlap. They are not one laminar family.
    covers=[{0,2},{0,1},{1,2}];B=[1,1,1]
    minword=min(mask.bit_count() for mask in range(8) if all(sum(t in s and not mask&(1<<j)
                       for j,s in enumerate(covers))<=1 for t in range(3)))
    date_bound=max(sum(any(mask&(1<<t) for t in s) for s in covers)-mask.bit_count() for mask in range(8))
    require(minword==2 and date_bound==1,"expected third-family failure")
    return dict(repeated_source_dates=dates,true_nonconvex=nonconvex,total_actual_active=caps,
                true_cache_words=0,false_hull_words=1,physical_proofs=queries,
                arbitrary_third_family_integer=2,arbitrary_third_family_fractional=1.5,
                arbitrary_third_family_date_lower=1)


def run():
    count=0;histories=0
    for n in range(1,6):
        for seq in product((b"x",b"y"),repeat=n):
            for mask in range(1<<(n-1)):
                dates=[i+1 for i in range(n-1) if mask&(1<<i)]+[n]
                panels=[tuple(0 for _ in dates),tuple((i+1)%4 for i in dates),tuple(n-i for i in dates)]
                count+=exhaustive(seq,dates,panels);histories+=1
    rows=[b"v"]*11;ds=[7,8,11]
    count+=exhaustive(rows,ds,list(product(range(5),range(4),range(5))))
    out=dict(histories=histories+1,primal_subset_and_original_date_checks=count,**repeated_physical())
    print(json.dumps(out))


if __name__=="__main__":run()
