"""Compare the very same cold windows with the native cumulative VIndex and full posting controls."""

import argparse
from bisect import bisect_left
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
from types import SimpleNamespace

from bench_split_native_service import opened
from bench_vindex_dated_storage import Original
from check_bounded_native_service import OUT as BOUNDED
from check_catalog_splice_source import OUT, ZIP
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE
from check_signed_native_hard import raw_sides
from check_version_page_service import load
from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import decode, encode
from monotone_graph import Reader
from native_bounded_custody import Cache
from native_bounded_proof import ordinary, prove
from packed_digit_runs import require
from rank_page_batches import Ed25519
from rank_page_cover import Directory
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import SourceValues,bit,verify_lookup
from vindex_history import Opening, leaf, verify_positions, verify_raw_records


def ticket(db,e,k):
    v = db._root_id(e)
    if v < 0:
        return None
    while v < db.j:
        site = db.meta.rank('branch_sites',v)-1
        a,b = db._children(v)
        v = b if bit(k,db.meta.number('bits',site)) else a
    name,data = db._leaf(v,k)
    return data if name == k else None


def delta(positions):
    prev = -1
    out = bytearray()
    for p in positions:
        out.extend(varint(p-prev-1))
        prev = p
    return bytes(out)


def response(trust,ask,wire):
    pub,context,policy = trust
    size,k,lo,hi,last = ask
    msg,sig,kind,point,form,rows,sides = decode(wire)
    require(Ed25519().verify(pub,msg,sig),'bad comparison issuer')
    origin,m,t,raw,root = decode(msg)
    require((origin,m,t) == (context,policy,size) and 0 <= lo <= hi <= t,'wrong native comparison request')
    if lo == hi:
        require((kind,point,form,rows,sides) == (0,None,None,[],b''),'invalid empty window')
        return ()
    if kind == 1:
        val,proof = point
        verify_lookup(root,k,val,proof)
    else:
        require(kind == 2,'unknown native opening')
        _,view,_ = ordinary(root,[k],point)
        val = view.lookup(k)
    if form is None:
        hits = verify_positions(val,0,size,lo,hi,last,None)
    elif form[0] == 0:
        _,bef,middle,aft,hidden,ops = form
        hits = verify_positions(val,0,size,lo,hi,last,Opening(bef,tuple(middle),aft,tuple(hidden),ops))
    else:
        flag,packed = form
        require(flag in (1,2) and val is not None,'bad complete posting mode')
        r = Reader(packed)
        p,positions = -1,[]
        while r.at < len(r.data):
            p += 1+natural(r)
            require(p < size,'out-of-range complete posting')
            positions.append(p)
        if flag == 2:
            missing = set(positions)
            positions = [i for i in range(size) if i not in missing]
        d = Directory(TreeHash,False)
        for i in positions:
            d.append_leaf(leaf(i))
        require(positions and d.root() == val,'wrong original full posting root')
        hits = tuple(positions[bisect_left(positions,lo):bisect_left(positions,hi)])
        if last:
            hits = hits[-1:]
    require(len(rows) == len(hits) and len(sides)%32 == 0,'wrong number of source rows or digests')
    if hits:
        verify_raw_records(t,raw,tuple(hits),tuple(rows),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:
        require(not sides,'extra native source payload')
    return tuple(hits)


def run(case,incidence=False):
    loc,dates,raw_rows,raw,posts,_,pins = load(case)
    plan = NativePlan(loc)
    require(plan.roots == pins,'unrelated native map history')
    origin = 'ats-native-comparison/'+case
    _,trust,_,_,_,_ = config('go' if case in ('go','go49152') else 'sabre')
    sign = Ed25519()
    pub,sk = sign.new_key()
    enrolled = pub,origin.encode(),trust.policy
    counts = {k:len(ps) for k,ps in posts.items()}
    # The splice harness breaks the most-frequent tie by first occurrence in source order.
    hot = min(posts,key=lambda k:(-counts[k],posts[k][0],k))
    rare = min(counts,key=lambda k:(counts[k],k))
    middle = min(counts,key=lambda k:(abs(counts[k]-3),k))
    names = list(dict.fromkeys((hot,rare,middle,b'!!ats-splice-absent!!')))
    selected = sorted({(len(dates)-1)*i//9 for i in range(10)})
    folder = OUT/case
    sums = Counter()
    golden = sha256()
    matched_answers = []
    transport = Counter()
    with ExitStack() as st:
        provider = opened(st,Original(loc,True))
        db = opened(st,Archive(SIDE/(case+'-16'),loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        cache = opened(st,Cache(BOUNDED/case/'1-mixed',plan.identity))
        source = opened(st,SourceValues(folder,existing=True))
        physical = sum(f.size for f in (db.meta,db.map,*db.store.values()))+cache.table.size
        for e in selected:
            t = dates[e]
            orig = SimpleNamespace(n=t,root=raw.at(t).root,subroot=source.subroot)
            msg = encode([origin.encode(),trust.policy,t,orig.root,pins[e+1]])
            sig = sign.sign(sk,msg)
            for k in names:
                val,path,_ = provider.lookup(e+1,k)
                coded,_ = prove(db,e+1,[k],cache)
                data = ticket(db,e+1,k)
                entire = db.window(data,0,t,False)
                full = entire.hits if entire is not None else ()
                require(tuple(full) == tuple(p for p in posts.get(k,()) if p < t),'wrong genuine native postings')
                complement = set(full)
                for lo,hi,last in ((0,t,False),(t//2,t,False),(0,t,True),(t//3,t//3,False)):
                    ask = t,k,lo,hi,last
                    ps = tuple(p for p in full if lo <= p < hi)
                    if last:
                        ps = ps[-1:]
                    rows = [source.rows(p) for p in ps]
                    sides = raw_sides(orig,ps,dict(zip(ps,rows,strict=True))) if ps else b''
                    if lo == hi:
                        variants = [('empty',encode([msg,sig,0,None,None,rows,sides]))]
                    else:
                        o = db.window(data,lo,hi,last)
                        forms = [('none',None)]
                        if o is not None:
                            forms = [('guards',[0,o.before,list(o.hits),o.after,list(o.hidden),o.ops]),
                                     ('all',[1,delta(full)]),
                                     ('complement',[2,delta(p for p in range(t) if p not in complement)])]
                        variants = [(tag+'-'+str(kind),encode([msg,sig,kind,body,form,rows,sides]))
                                    for tag,form in forms for kind,body in ((1,[val,path]),(2,coded))]
                    tag,wire = min(variants,key=lambda x:len(ZIP.compress(x[1])))
                    held = min(len(ZIP.compress(encode(decode(w)[2:]))) for _,w in variants) if lo != hi else 0
                    require(response(enrolled,ask,wire) == ps,'matched old window was not authenticated')
                    if incidence:
                        from check_carry_splice_source import compress
                        # Both directories get the same whole-response CBOR/Zstd-3/Zstd-19 selection.
                        if lo == hi:
                            price = len(compress([b'',[],b''])[0])
                        else:
                            price,winner,chosen = min((len(compress(decode(v)[2:])[0]),tag,v) for tag,v in variants)
                            require(response(enrolled,ask,chosen) == ps,'cheapest original response did not verify')
                            transport['chosen_'+winner] += 1
                        transport['held_complete_bytes'] += price
                        matched_answers.append([len(ps),sha256(encode([list(ps),tuple(TreeHash.leaf(r) for r in rows)])).digest()])
                    if e == selected[0] or e == selected[-1]:
                        for _,w in variants:
                            require(response(enrolled,ask,w) == ps,'native control variant disagrees')
                    golden.update(encode([t,k,lo,hi,last,list(ps)]))
                    sums.update(queries=1,returned=len(ps),raw_body_bytes=sum(map(len,rows)),raw_side_bytes=len(sides),
                                actual_selected_wire=len(wire),complete_zstd_bytes=len(ZIP.compress(wire)),held_minimum=held)
                    sums['chosen_'+tag] += 1
    comparison = json.loads((folder/'published-splice.json').read_bytes())['matched']
    require(all(sums[k] == comparison[k] for k in ('queries','returned','raw_body_bytes','raw_side_bytes')),
            'cumulative and ordered controls did not compare the same source bodies and raw openings')
    result = dict(case=case,source_rows=len(raw_rows),epochs=len(dates),requests=len(selected)*len(names)*4,
                  ordinary_witness_files_with_postings=physical,matched=dict(sums),requested_answers=golden.hexdigest())
    if incidence:
        dest = Path('tmp/incidence-directory-2026-11-25')/case
        result['held_transport'] = dict(transport)
        result['body_commitments'] = sha256(encode(matched_answers)).hexdigest()
        prior = json.loads((dest/'report.json').read_bytes())
        require(result['body_commitments'] == prior['arms']['frequency']['windows']['answers'],
                'different authenticated response cohort under original VIndex')
        save_report(dest/'vindex.json',result)
    else:
        save_report(folder/'cumulative-native.json',result)
    print(case,result['requests'],transport.get('held_complete_bytes',sums['complete_zstd_bytes']),physical,flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',choices=('go','go49152','sabre','argon'))
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    cli.add_argument('--incidence',action='store_true')
    args = cli.parse_args()
    os.sched_setaffinity(0,{args.core})
    run(args.case,args.incidence)
