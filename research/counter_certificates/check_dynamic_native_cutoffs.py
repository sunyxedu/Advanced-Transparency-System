"""Check replay-cutoff assignment curves on two real historical BI trees and verify the winning original answers."""

from bisect import bisect_right
from collections import defaultdict
from hashlib import sha256
import json

from binary_historical_control import verify_source
from check_dynamic_interval_assignment import AREA,bench
from check_extended_source_queries import native,cold
from check_lifetime_fused_source import current
from check_progressive_bi_source import cohort
from check_shared_window_service import wanted
from ct_balance_log import route
import external_prefix_caps as wire
from packed_digit_runs import require
from progressive_issuer_views import at_view,fields
from progressive_bi_source import replay_answers
import rank_batch_service as native_read
from reader_raw_cover import RawCover,read_cover
import shared_issuance_cover
import shared_window_inputs
from shared_window_service import checked_requests
from term_interval_portfolio import Period


def real_atoms(qs,answers):
    required=set()
    positions=set()
    for req,found in zip(qs,answers,strict=True):
        _,_,_,k,lo,hi,last,_=req
        low=found[-1][0] if last and found else lo
        required.update((k,p) for p in range(low,hi))
        positions.update(p for p,_ in found)
    return sorted(required,key=lambda pair:(route(pair[0]),pair[1])),positions


def directory_path(root,k):
    # A real descendant's name supplies the complete numerical pivot of its canonical Patricia branch.
    nodes=[]
    v=root
    while v is not None:
        nodes.append(v)
        if not hasattr(v,'bit'):
            break
        leaf=v
        while hasattr(leaf,'bit'):
            leaf=leaf.left
        bit=1<<(255-v.bit)
        pivot=(leaf.key//(2*bit))*(2*bit)+bit
        v=v.right if k>=pivot else v.left
    return nodes


def scope_terms(s,epoch,atoms):
    root=s.ordinary.native[epoch]
    ledger={}
    def visit(id_,idx,w):
        value=ledger.get(id_)
        if value is None:
            ledger[id_]=[idx,idx,w]
        else:
            require(value[1]+1==idx and value[2]==w,'native obligation has holes in the common order')
            value[1]=idx
    cached={}
    max_dir=max_post=0
    for i,(name,p) in enumerate(atoms):
        if name not in cached:
            k=route(name)
            path=directory_path(root,k)
            heads=s.postings(name,index=epoch)[1]
            item=None
            if heads:
                dates,parts=s.ordinary.versions[k]
                entry=bisect_right(dates,s.views['ordinary'][epoch].size)-1
                item=parts[entry].item
                require(path[-1].key==k and heads==[parts[entry].history],'different real Patricia terminal')
            else:
                require(not path or path[-1].key!=k,'misclassified numeric absence')
            cached[name]=path,heads,item
        path,heads,item=cached[name]
        max_dir=max(max_dir,len(path))
        for node in path:
            # A literal opaque reference occupies 33 bytes. An expanded fork costs
            # 2 + 33 + 33. A full actual leaf costs 1 + 32 + 48.
            visit(('directory',id(node)),i,35 if hasattr(node,'bit') else 48)
        if item is not None:
            visit(('typed terminal',name),i,len(item.encode()))
        depth=0
        for node in heads:
            while node is not None and node.ref.first<=p<=node.ref.last and node.children:
                left,right=node.children
                visit(('posting',name,id(node)),i,len(left.ref.encode())+len(right.ref.encode()))
                depth+=1
                node=right if p>=right.ref.first else left
        max_post=max(max_post,depth)
    return [Period(a,b,w) for a,b,w in ledger.values()],max_dir,max_post


def pieces(atoms,assignments,side):
    out=[]
    for (k,p),label in zip(atoms,assignments,strict=True):
        if side==label:
            if out and out[-1][0]==k and out[-1][2]==p:
                out[-1]=(k,out[-1][1],p+1,False)
            else:
                out.append((k,p,p+1,False))
    return out


def verify_plan(s,views,menu,qs,expected,atoms,raw,plan):
    h=plan.cutoff
    data=read_cover(s.views['ordinary'][-1].size,h,s.views['ordinary'][-1].raw,raw.encode(h))
    replay=pieces(atoms,plan.choices,None)
    groups=replay_answers(s.trust,(s.reader,s.wasm),data,h,replay)
    actual_proof_bytes=0
    for c,e in enumerate(menu):
        sub=pieces(atoms,plan.choices,c)
        if not sub:
            continue
        require(all(t[2]<=views[e].size for t in sub),'selected a view that cannot cover a requested raw position')
        directory,program,_=fields(s,e,sub)
        requests=at_view(views[e],e,sub)
        pins,keys=native_read.requests_at(requests,{e:views[e]},views[e])
        answers,_=native_read.read_program(views[e],requests,pins,keys,directory,program,supplied_rows=data)
        groups.update(zip(sub,answers,strict=True))
        actual_proof_bytes+=len(directory)+len(program)
    output=defaultdict(dict)
    for (k,a,b,_),values in groups.items():
        for p,body in values:
            require(a<=p<b and output[k].setdefault(p,body)==body,'invalid or contradictory original response')
    answer=[]
    for q,known in zip(qs,expected,strict=True):
        _,_,_,k,lo,hi,last,_=q
        result=tuple((p,body) for p,body in sorted(output[k].items()) if lo<=p<hi)
        result=result[-1:] if last else result
        if last and known:
            candidate=known[-1][0]
            require(result and result[-1][0]==candidate,'unbound latest lower guard')
        answer.append(result)
    require(tuple(answer)==expected,'the winning actual replay/native plan returned different original records')
    return actual_proof_bytes


def run(case,n,mode='standard'):
    s,_,signed=current(case,n)
    require(mode in ('standard','mixed'),'unknown genuine source cohort')
    qs=cohort(s,mode)
    expected=tuple(wanted(s,qs))
    require(tuple(cold(s,'ordinary',qs,native(s,'ordinary',qs)))==expected,'unchanged genuine original native control differs')
    source=verify_source(s.trust,s.images['ordinary'],[s.receipts['ordinary']],s.host,signed,s.notes)
    last=source[1].index
    menu=(last-1,last)
    ids=sorted(set(menu)|{q[0] for q in qs})
    proof=s.catalogues['ordinary'].prove(ids)
    views=shared_issuance_cover.verify(source,ids,proof)
    pins=checked_requests('ordinary',qs,source,views)
    certified={v.size:v.raw for v in views.values()}
    bridge=shared_window_inputs.produce(s.tree,pins,certified,{})
    shared_window_inputs.verify(pins,certified,{},bridge)
    atoms,returned=real_atoms(qs,expected)
    raw=RawCover(s.raw[:n],returned)
    require(raw.root.digest==views[last].raw,'native raw archive differs from original source')
    fees=[(0 if p<views[menu[0]].size else None,0) for _,p in atoms]
    left,dl,pl=scope_terms(s,menu[0],atoms)
    right,dr,pr=scope_terms(s,menu[1],atoms)
    # Both stock checkpoints are acquired once in this fixed-authorization comparison.
    # The variable directory tariff itself is an explicit native field model; independent
    # verification of the winning route below uses the unchanged stock ranked proof codec.
    common=len(wire.encode([s.receipts['ordinary'].read_bytes(),signed,ids,proof,bridge]))
    common+=8+(len(atoms)+7)//8+8*sum(q[6] for q in qs)
    prices=[(h,common+raw.cost(h)) for h in range(n+1)]
    best,stats=bench(len(atoms),left,right,[p+1 for _,p in atoms],fees,(33,33),prices)
    require(all(a<=b for a,b in zip(stats['crossing_starts'],(dl+pl+1,dr+pr+1))),
            'distinct crossing starts exceed genuine directory/terminal/posting depth')
    verified=verify_plan(s,views,menu,qs,expected,atoms,raw,best)
    output=dict(stats,case=case,n=n,cohort=mode,requested=len(qs),size=[views[e].size for e in menu],verified_sha256=sha256(wire.encode(expected)).hexdigest(),
        mandatory_common_tariff=common,old_raw_pins=len(pins),old_native_pins=len(views),heights=[(dl,pl),(dr,pr)],
        cost=best.cost,cutoff=best.cutoff,classified=dict(replay=best.choices.count(None),left=best.choices.count(0),right=best.choices.count(1)),
        verified_ranked_directory_and_posting_bytes=verified,actual_raw_acquisition_bytes=raw.cost(best.cutoff),curve=best.curve,
        atoms=[[k.hex(),p] for k,p in atoms],choices=best.choices)
    AREA.mkdir(exist_ok=True,parents=True)
    suffix='' if mode=='standard' else '-'+mode
    (AREA/(case+str(n)+suffix+'.json')).write_text(json.dumps(output,indent=2)+'\n')
    print(case,n,mode,best.cutoff,output['classified'],stats,flush=True)


if __name__=='__main__':
    import sys
    run(sys.argv[1],int(sys.argv[2]),sys.argv[3] if len(sys.argv)>3 else 'standard')
