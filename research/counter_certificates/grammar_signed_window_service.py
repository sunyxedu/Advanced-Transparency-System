"""Cold historical window projection with signed original chronology and held ordinary issuer roots."""

from bisect import bisect_left
from collections import Counter,defaultdict
from hashlib import sha256
from pathlib import Path
from time import perf_counter_ns
from types import SimpleNamespace

import checkpoint_manifest as manifest
from check_ct_certified_service import policy
import external_prefix_caps as caps
import grammar_window_projection as gw
import licensed_record_projection as licensed
from packed_digit_runs import require
from public_repair_service import wire,unwire
from rfc_source_batch import aligned_widths
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release
from verified_merkle_grammar import encodings,verify


def expanded(trace):
    stack=[len(trace.nodes)-1] if trace.nodes else []
    while stack:
        i=stack.pop();entry=trace.nodes[i]
        if entry.children:stack.extend(reversed(entry.children))
        else:
            t=entry.raw_term
            yield trace.source.nodes[t],trace.source.hashes[t],entry.keys


def perfect_hash(source,start,width):
    i=len(source.nodes)-1
    while source.widths[i]!=width:
        a,b=source.nodes[i]
        if start<source.widths[a]:i=a
        else:i,start=b,start-source.widths[a]
    require(start==0,'unaligned verifier source cell')
    return source.hashes[i]


def native_roots(trust,dates,trace,held):
    """Directly rebuild the original BI from the verified source and actual mapper."""
    keys=[];digests=[]
    for _,h,ks in expanded(trace):
        keys.append(ks);digests.append(h)
    frames=[];start=0
    for end in dates:
        rows,_=licensed.full_rows(keys,start,end,digests)
        cursor=start;tiles=[]
        for w in aligned_widths(start,end):
            tiles.append(perfect_hash(trace.source,cursor,w));cursor+=w
        frames.append(manifest.Manifest(trust.policy,start,end-start,tuple(tiles),rows))
        start=end
    native,_=licensed.native_endpoints('ordinary',trust,frames,SimpleNamespace(
        roots={n:trace.source.original_root(n) for n in dates}))
    require(all(release('ordinary',native[i])[2]==h for i,h in held.items()),
            'native original historical issuer root differs')
    return keys


def local_answers(labels,requests):
    by=defaultdict(list)
    for p,ks in enumerate(labels):
        for k in ks:by[k].append(p)
    answers=[]
    for _,_,_,key,lo,hi,mode,_ in requests:
        sites=by.get(key,())
        a=bisect_left(sites,lo);b=bisect_left(sites,hi,a)
        if mode=='count':answers.append(b-a)
        elif mode=='latest':answers.append(sites[b-1] if a<b else None)
        else:answers.append(list(sites[a:b]))
    return answers


def read(trust,wasm,driver,go,request,packet):
    # The original query/pins and installed policy are verifier inputs.
    tag,dates,requests=caps.decode(request)
    require(tag==b'GRask001' and type(dates) is list and dates and type(requests) is list and
            all(type(r) is list and len(r)==8 and r[6] in ('count','full','latest') for r in requests),
            'unrecognized historical window request')
    original=[[*r[:6],r[6]=='latest',r[7]] for r in requests]
    pins,held,end=genesis.public_request(dates,original)
    require(end==dates[-1] and all(a<b for a,b in zip([0,*dates[:-1]],dates)),'unbound terminal history')
    tag,shape,n,root,stamp,source,answers=unwire(packet)
    require(tag==b'GRhist01' and shape in ('project','locally','packed') and n==end and type(answers) is list,
            'wrong source packet')
    start=perf_counter_ns()
    signed_size,_=signed.read_digest(trust.origin,n,root,stamp,go)
    graph=verify(n,root,source,lambda raw:(() for _ in raw))
    require(all(graph.original_root(size)==h for size,h in pins.items()),'incorrect historical raw pin')
    t1=perf_counter_ns()
    require(sha256(Path(wasm).read_bytes()).digest()==trust.policy,'incorrect installed mapper')
    with policy(driver,wasm,trust.policy) as mapped:
        trace=gw.Trace.from_chronological_replay(graph,mapped)
    t2=perf_counter_ns()
    labels=native_roots(trust,dates,trace,held)
    t3=perf_counter_ns()
    q=[(size,lo,hi,key,mode) for _,size,_,key,lo,hi,mode,_ in requests]
    if shape=='locally':
        require(not answers,'unexpected detached answer data')
        answers=local_answers(labels,requests)
        stats=dict(indexed_original_occurrences=sum(map(len,labels)))
    elif shape=='packed':
        stats=gw.certified_counts_packed(trace,q,answers,pins)
    elif any(item[4]=='count' for item in q):
        stats=gw.certified_counts(trace,q,answers,pins)
    else:
        stats=gw.certified_reports(trace,q,answers,pins)
    t4=perf_counter_ns()
    # Hash the actual (position, original-body) sequences on the same contract.
    original_answers=[]
    for req,answer in zip(q,answers,strict=True):
        if req[4]=='count':v=answer
        else:
            positions=answer if req[4]=='full' else ([] if answer is None else [answer])
            v=[(i,trace.at(i)[0]) for i in positions]
        original_answers.append(sha256(caps.encode(v)).digest())
    return original_answers,dict(signed_head=signed_size,raw_records=n,raw_terms=len(graph.nodes),
            state_terms=len(trace.nodes),vm_original_calls=trace.leaf_calls,held_raw_pins=len(pins),held_native_pins=len(held),
            signature_and_raw_source_ns=t1-start,approved_sequential_replay_ns=t2-t1,ordinary_issuer_rebuild_ns=t3-t2,
            query_phase_ns=t4-t3,queries=len(q),**stats)


def cohort(s,kind):
    counts=Counter(k for group in s.labels for k in set(group))
    common=[k for k,_ in counts.most_common(12)]
    rare=sorted(counts,key=lambda k:(counts[k],k))[:12]
    keys=sorted({*common,*rare,b'unregistered-window-grammar-original'})
    req=[]
    for e,v in enumerate(s.views['ordinary']):
        n,raw,aux=release('ordinary',v)
        spans=sorted({(0,n),(n//3,n),(max(0,n-16),n),(n//4,n//2)})
        for lo,hi in spans:
            for key in keys:
                modes=['count'] if kind=='count' else ['full','latest']
                for mode in modes:req.append([e,n,raw,key,lo,hi,mode,aux])
    return req


def prepare(s,kind):
    dates=[v.size for v in s.views['ordinary'][1:]]
    req=cohort(s,kind);n=dates[-1]
    raw,graph=encodings(s.raw)
    src=min((raw,graph),key=len)
    evidence=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    answers=local_answers(s.labels,req)
    expected=[]
    for r,ans in zip(req,answers,strict=True):
        if r[6]=='count':v=ans
        else:v=[(p,s.raw[p]) for p in (ans if r[6]=='full' else ([] if ans is None else [ans]))]
        expected.append(sha256(caps.encode(v)).digest())
    root=s.tree.at(n).root
    req_wire=caps.encode([b'GRask001',dates,req])
    packets={mode:wire([b'GRhist01',mode,n,root,evidence,src,[] if mode=='locally' else answers])
             for mode in ('project','packed','locally')}
    return req_wire,packets,expected,dict(literal_source_bytes=len(raw),grammar_source_bytes=len(graph),actual_source_bytes=len(src),
            explicit_claim_bytes=len(caps.encode(answers)),native_source_receipt_sha256=sha256(s.receipts['ordinary'].read_bytes()).hexdigest())
