"""Verify a hash cut against a genuinely certified raw-byte projection and the original signed log."""

from bisect import bisect_left
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from blind_native_hash_program import Program,encode,placement,evaluate_cut,boundary_digest
from byte_row_projection import decode_plan,pieces
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal,varint
from multihead_pascal_service import JointOrigin,origin_pool
from native_reorder_tape import natural,take
from packed_digit_runs import require
from partial_raw_gap_service import cover_hash,proof
from partial_wasm_guard import sparse_evaluate
from rank_page_cover import Directory
import shared_window_genesis as genesis


def review_term(n,shape,shown):return pack('>II',n,len(shape))+shape+shown


def assignment_for(program,known,prices):
    return placement(program,known,*prices[:3],upstream=prices[3] if len(prices)==4 else None,
                     recompute=len(prices)==4)


def plan_hash(prices,tape):
    return sha256((b'BHplan02' if len(prices)==4 else b'BHplan01')+tape).digest()


def prepare(s,parent,dates,role,prices):
    n=dates[-1];leaves=[TreeHash.leaf(x) for x in s.raw[:n]]
    program=Program(s.labels[:n],dates,s.trust.rules(),(role,))
    known={i:leaf for i,(_,shape,leaf,_) in enumerate(parent.entries) if not shape}
    assignment=assignment_for(program,known,prices);tape,sent=encode(program,n,assignment,two_way=len(prices)==4)
    values,roots=program.complete(leaves)
    public=sha256(b'BHview01'+pack('>I',n))
    witness=BytesIO();witness.write(b'BHjob001'+parent.journal+pack('>I',n))
    for c in parent.counts:witness.write(pack('>I',c))
    for length,shape,h,shown in parent.entries:
        material=review_term(length,shape,shown)
        public.update(material);witness.write(material)
        if shape:witness.write(h)
    if len(prices)==4:
        witness.write(tape[:4])
        for j in sorted(assignment.received_by_prover):witness.write(values[j])
        witness.write(tape[4:])
    else:witness.write(tape)
    boundary=boundary_digest(assignment,values,two_way=len(prices)==4)
    claim=(b'BHvalid1'+pack('>I',n)+s.tree.at(n).root+public.digest()+plan_hash(prices,tape)+boundary)
    return witness.getvalue(),claim,(program,assignment,values,roots)


def deliver(s,parent,dates,role,prices,compiled,requests,positions,receipt):
    program,assignment,values,roots=compiled
    need={v for v in program.outputs.values() if type(v) is int}
    known={i for i,p in enumerate(program.positions) if not parent.entries[p][1]}
    hand=b''.join(values[i] for i in sorted(assignment.sent-need-known))
    pins,issued,_=genesis.public_request(dates,requests);n=dates[-1]
    chrono=sorted({x for x in pins if x>0}|{n})
    schedule=origin_pool(s,chrono)
    headers=bytearray();body=bytearray();partial=[]
    for i,(length,shape,h,shown) in enumerate(parent.entries):
        headers.extend(varint(length)+varint(len(shape))+shape)
        if shape and i in positions:
            partial.append(i);body.extend(s.raw[i])
        else:body.extend(shown)
    offered=[[e,h] for (k,e),h in roots.items() if k==role and e not in issued]
    d=Directory(TreeHash,True)
    for v in s.raw:d.append_leaf(TreeHash.leaf(v))
    return [b'BHcold01',dates,list(prices),receipt,schedule,bytes(headers),bytes(body),partial,
            proof(d,partial) if partial else b'',offered,hand]


def read(trust,role,dates,requests,wire,approved,host,guard,notes,*,predicate=None):
    require(type(wire) is list and len(wire)==11 and wire[0]==b'BHcold01' and wire[1]==dates
            and dates and type(wire[2]) is list and len(wire[2]) in (3,4) and all(type(t) is int and 0<=t<=1<<20 for t in wire[2]),
            'wrong original cut program')
    _,_,prices,receipt,original,header,data,selected,raw_evidence,offered,hand=wire
    pins,issued,_=genesis.public_request(dates,requests);n=dates[-1]
    require(type(selected) is list and all(type(i) is int and 0<=i<n for i in selected)
            and selected==sorted(set(selected)) and type(hand) is bytes and len(hand)%32==0,'invalid returned source selection')
    chrono=sorted({x for x in pins if x>0}|{n})
    actual=JointOrigin(trust.origin,chrono,*original,notes)
    require(all(actual.node(0,p)==h for p,h in pins.items()),'wrong original chronological pin')
    with TemporaryDirectory() as tmp:
        p=Path(tmp)/'receipt';p.write_bytes(receipt);journal=verified_journal(host,approved,p)
    require(len(journal)==140 and journal[:12]==b'BHvalid1'+pack('>I',n) and
            journal[12:44]==actual.node(0,n),'blind cut is not for this authentic source')
    h=BytesIO(header);contents=BytesIO(data);review=sha256(b'BHview01'+pack('>I',n))
    frames=[];payloads={};known={};returned_hash={};selected_set=set(selected);total=0
    for i in range(n):
        length=natural(h);sz=natural(h);total+=length
        require(length<=(4<<20)-12 and sz<=12*length+8200 and total<1<<29,'unsupported source byte extent')
        shape=take(h,sz);plan=decode_plan(length,shape) if shape else []
        req=sum(b-a for a,b,_ in plan)
        raw=take(contents,length) if i in selected_set or not shape else None
        if raw is not None:
            shown=b''.join(raw[a:b] for a,b,c in pieces(length,plan) if c is None)
            payloads[i]=raw
            if not shape:known[i]=TreeHash.leaf(raw)
            else:returned_hash[i]=TreeHash.leaf(raw)
        else:shown=take(contents,length-req)
        require(i not in selected_set or shape,'unneeded full-row selector')
        review.update(review_term(length,shape,shown))
        fs=[];off=0
        for a,b,c in pieces(length,plan):
            if c is None:fs.append((a,shown[off:off+b-a],None));off+=b-a
            else:fs.append((a,b-a,c))
        frames.append((length,fs))
    require(not h.read(1) and not contents.read(1) and review.digest()==journal[44:76],'unauthenticated original projection')
    if selected:
        r=BytesIO(raw_evidence)
        require(cover_hash(n,selected,returned_hash.__getitem__,lambda a,b:take(r,32))==journal[12:44] and not r.read(1),
                'returned body absent from the genuine raw prefix')
    else:require(not raw_evidence,'extraneous output proof')
    if predicate is None:
        require(all(c in (None,0) for _,fs in frames for _,_,c in fs),'unapproved byte exclusion observer')
        labels=sparse_evaluate(guard,[(n,[(a,v) for a,v,c in fs if c is None]) for n,fs in frames])
    else:
        checker,needles=predicate
        feed=[]
        for length,fs in frames:
            spans=[]
            for a,x,c in fs:
                if c is None:spans.append((128,x))
                else:
                    mask=sum(1<<j for j,v in enumerate(needles) if (c>>v)&1)
                    spans.append((mask,x))
            feed.append((length,spans))
        labels=checker(guard,feed,needles)
    program=Program(labels,dates,trust.rules(),(role,))
    assignment=assignment_for(program,known,prices)
    tape,_=encode(program,n,assignment,two_way=len(prices)==4)
    require(plan_hash(prices,tape)==journal[76:108],'incorrect hash circuit for the actual mapper output')
    targets={(role,e):v for e,v in issued.items()}
    require(type(offered) is list and all(type(x) is list and len(x)==2 and type(x[0]) is int and
            type(x[1]) is bytes and len(x[1])==32 for x in offered),'bad historical terminal values')
    for e,v in offered:
        require((role,e) not in targets,'duplicate old auxiliary pin')
        targets[role,e]=v
    require(set(targets)==set(program.outputs),'missing original auxiliary release')
    evaluate_cut(program,assignment,known,journal[108:],iter(hand[i:i+32] for i in range(0,len(hand),32)),targets,
                 two_way=len(prices)==4)
    positions={}
    for i,names in enumerate(labels):
        for k in names:positions.setdefault(k,[]).append(i)
    ans=[];used=set()
    for _,_,_,k,lo,hi,last,_ in requests:
        ps=positions.get(k,());a=bisect_left(ps,lo);b=bisect_left(ps,hi)
        hits=ps[b-1:b] if last and a<b else ps[a:b]
        require(all(i in payloads for i in hits),'incomplete original output')
        used.update(hits);ans.append(tuple((i,payloads[i]) for i in hits))
    require(set(selected)==used-known.keys(),'different partial output set')
    return ans,dict(raw_root=journal[12:44].hex(),size=n,external_signed_size=actual.n,operations=len(program.gates),
                    transferable_words=len(hand)//32,receiver_operations=len(assignment.receiver-set(range(len(program.positions)))),
                    proved_operations=len(assignment.prover-set(range(len(program.positions)))),raw_output_positions=len(used),
                    receiver_inputs_to_prover=len(getattr(assignment,'received_by_prover',())))
