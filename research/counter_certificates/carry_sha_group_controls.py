"""Detached matched original raw, CARRY, stock B+ and available genuine FQ controls."""

from pathlib import Path
from tempfile import TemporaryDirectory
import sys

from check_ct_certified_service import policy
from check_extension_crossover import brotli_bytes
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import Trust
from external_prefix_caps import encode,decode
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
from rank_page_cover import Directory
import rank_source_windows as indexed
import shared_manifest_source as carry
import shared_window_genesis as genesis
import shared_window_genesis_head as origin


def read(cfg,qs,wire):
    trust=Trust(*cfg[0]);host,note=cfg[1:3]
    if wire.startswith((b"GRB",genesis.TAG)):
        if wire.startswith(b"GRB"):wire=genesis.TAG+wire[3:4]+brotli_bytes(wire[4:],compress=False)
        n=max(q[1] for q in qs)
        signed,records,embedded=genesis.unpack(wire,n)
        require(embedded is None,"different installed mapper role")
        tree=Directory(TreeHash,True);labels=[]
        wasm=Path(cfg[4]);driver=Path(cfg[5])
        from hashlib import sha256
        require(sha256(wasm.read_bytes()).digest()==trust.policy,"wrong original program")
        with policy(driver,wasm,trust.policy) as engine:
            for start in range(0,n,128):labels.extend(engine(records[start:start+128]))
        for row in records:tree.append_leaf(TreeHash.leaf(row))
        size,_,_=origin.read(trust.origin,tree.at(n),signed,note)
        outputs=[]
        for _,t,pin,k,l,h,last in qs:
            require(l<=h<=t and tree.at(t).root==pin,"wrong canonical raw prefix")
            ps=[p for p in range(l,h) if k in labels[p]]
            outputs.append([[p,records[p]] for p in (ps[-1:] if last else ps)])
        return [size,outputs]
    tag,cert,link,*fields=unpack(wire)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/"source";path.write_bytes(cert)
        if tag==b"OCcarry1":
            source=carry.authenticate(trust,path,host);seen={}
            answers,_=indexed._read("raw",source,[[0,*q[1:],None] for q in qs],fields[0],
                     lambda n,r:origin.read_digest(trust.origin,n,r,link,note),observed=seen)
            require(all(q[0]<len(seen["issued_sizes"]) and seen["issued_sizes"][q[0]]==q[1] for q in qs),
                    "unrelated original source calendar")
            return [seen["external_signed_size"],[[list(v) for v in row] for row in answers]]
        if tag in (b"OCBplus1",b"GSBmulti"):
            from collections import defaultdict
            import flat_sorted_source as flat
            import snapshot_hash_archive
            anchor=flat.Anchor.parse(verified_journal(host,cfg[6],path))
            previous=fields[0]
            native=flat.bind_authorities("ordinary",trust,cfg[7],previous,anchor.policy,anchor.last,anchor.certified,
                                         link,note,compact_signature=True)
            ctx=flat.Approved(anchor,"ordinary",native)
            by=defaultdict(list)
            for i,(e,t,pin,k,l,h,last) in enumerate(qs):by[e].append((i,t,pin,k,l,h,last))
            sets=[[fields[1],fields[2]]] if tag==b"OCBplus1" else fields[1]
            out=[None]*len(qs)
            for (e,rows),(cut,proof) in zip(by.items(),sets,strict=True):
                head=flat.read_cut(ctx,*cut)
                require(all((head.epoch,head.size,head.raw)==(e,v[1],v[2]) for v in rows),"wrong old native B+ head")
                vals=snapshot_hash_archive.read(head,[(route(v[3]),*v[4:]) for v in rows],proof)
                for v,hits in zip(rows,vals,strict=True):out[v[0]]=[list(z) for z in hits]
            return [native[2],out]
        require(cfg[8] and tag in (b"FQcold02",b"FQshare1",b"FQunion1"),"unavailable true issued FQ window path")
        import frequency_bank_source as fq
        from incidence_query import read as ask
        from vindex_history import verify_raw_records
        views,signed=fq.read_journal(verified_journal(host,cfg[8],path),trust,link,note,compact=True)
        if tag==b"FQunion1":
            from collections import defaultdict
            from multikey_incidence_directory import bank_read
            from vindex_cold_public import decode_increasing
            openings,shared=fields
            grouped=defaultdict(list)
            for i,(e,t,raw,k,l,h,last) in enumerate(qs):
                require(1<=e<=len(views) and views[e-1][:2]==(t,raw),"wrong original FQ query pin")
                grouped[e].append((i,(k,l,h,last)))
            out=[None]*len(qs)
            for (e,items),(proof,selection) in zip(grouped.items(),openings,strict=True):
                bodies=shared if selection is None else [shared[j] for j in decode_increasing(selection)]
                accepted,_=bank_read(views[e-1][2],"frequency",views[e-1][0],[v for _,v in items],proof,bodies)
                for (i,_),entries in zip(items,accepted,strict=True):out[i]=entries
            return [signed,out]
        if tag==b"FQshare1":
            openings,shared=fields;parts=[[proof,[shared[i] for i in ids],sides] for proof,ids,sides in openings]
        else: [parts]=fields
        out=[]
        for (e,t,pin,k,l,h,last),(proof,bodies,sides) in zip(qs,parts,strict=True):
            require(1<=e<=len(views) and views[e-1][:2]==(t,pin),"wrong enrolled FQ view")
            answers=ask(views[e-1][2],"frequency",t,k,l,h,proof,bodies,latest=last)
            if sides:
                require(len(sides)%32==0,"bad original membership")
                verify_raw_records(t,pin,tuple(p for p,_ in answers),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
            out.append([list(v) for v in answers])
        return [signed,out]


if __name__=="__main__":
    cfg,qs=decode(Path(sys.argv[1]).read_bytes())
    sys.stdout.buffer.write(encode(read(cfg,qs,sys.stdin.buffer.read())))
