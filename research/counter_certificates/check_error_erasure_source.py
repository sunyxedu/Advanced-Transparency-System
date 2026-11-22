"""Actual stateful and stale-position repairs, common broadcasts, correct old pins and fail-closed checks."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from random import Random
import json
from check_ct_certified_service import policy
from check_extended_source_queries import questions
from check_shared_native_histories import obtain
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
import checkpoint_manifest as manifest
import external_prefix_caps as caps
import licensed_record_projection as licensed
from prefix_moment_archive import ROOT
from public_repair_service import original_replay,source_projection,sheet_wire
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from universal_row_repair import BlobSheets,RepairStore,encode_names,symbols


def reject(fn):
    try:fn()
    except (ValueError,AssertionError):return
    raise AssertionError('invalid origin or incomplete response accepted')


def original_runs():
    s=obtain('sabre',464);prior=Path('tmp/full-vm-prefix-2026-11-21')
    wasm=prior/'counter.wasm';digest=sha256(wasm.read_bytes()).digest()
    meta=json.loads((prior/'frames-counter/frames.json').read_bytes())
    baseline=json.loads(Path('tmp/scoped-vm-source-2026-11-22/service/counter/baseline.json').read_bytes())
    trust=replace(s.trust,policy=digest,initial=bytes.fromhex(meta['frames'][0]['before'])[40:],raw_image=bytes.fromhex(baseline['source_image']))
    dates=[1,3,8];rows=s.raw[:8];leaves=[TreeHash.leaf(v) for v in rows]
    with policy(s.reader,wasm,digest) as runner:truth=runner(rows)
    ordinary=genesis.BinaryIndex();grouped=genesis.GroupIndex(trust.rules())
    views={'ordinary':[ordinary.root],'grouped':[grouped.root]}
    base=0;frames=[]
    for i,b in enumerate(dates):
        m,pairs=manifest.from_leaves(digest,base,leaves[base:b],truth[base:b])
        stored=(prior/'frames-counter'/str(i)/'source.journal').read_bytes();assert m.statement()==stored
        frames.append(sha256(stored).hexdigest())
        ordinary.frame(base,b,rows,leaves,lambda _:truth[base:b],set(),{},transport_batch=8)
        grouped.append(pairs);views['ordinary'].append(ordinary.root);views['grouped'].append(grouped.root);base=b
    all_names=sorted({k for row in truth for k in row})+[b'absent-counter-key']
    # The same original packet covers readers with disjoint erased/stale body combinations.
    cache_sets=[(0,3),(6,4),(3,0),(2,1)]
    worst=max(sum(len(symbols(rows[i])) for i in pair) for pair in cache_sets)
    data=BlobSheets(worst);data.add(rows)
    payload=sheet_wire(8,data.sheet(8,location=3,lanes=5,payload=worst))
    link=signed.prove(trust.origin,s.signature,s.tree,8,s.notes)
    costs={}
    for kind,states in views.items():
        q=[[j,h,s.tree.at(h).root,k,l,h,last,states[j]] for j,end in enumerate([0,*dates]) for h in {end,end//2}
           for l in {0,h//2,h} for k in all_names for last in (False,True)]
        gold=[]
        for _,_,_,k,l,h,last,_ in q:
            seq=tuple((i,rows[i]) for i in range(l,h) if k in truth[i]);gold.append(seq[-1:] if last else seq)
        for empty,wrong in cache_sets:
            guess=list(rows);guess[empty]=b'';guess[wrong]=rows[(wrong+1)%8]
            answer,work=original_replay(kind,trust,link,dates,q,guess,{empty},1,payload,s.reader,wasm,s.notes)
            assert answer==gold and sorted((empty,wrong))==work['suspect']
        early=[v for v in q if v[0]<=1]
        earlier,_=original_replay(kind,trust,link,dates,early,guess,{empty},1,payload,s.reader,wasm,s.notes)
        assert earlier==[v for r,v in zip(q,gold,strict=True) if r[0]<=1]
        bad=[v.copy() for v in q];bad[-1][-1]=bytes(32)
        reject(lambda:original_replay(kind,trust,link,dates,bad,guess,{empty},1,payload,s.reader,wasm,s.notes))
        # An alternate signed original is not authorized by an untrusted field sheet.
        corrupted=[link[0],link[1][:-32]+bytes(32)]
        reject(lambda:original_replay(kind,trust,corrupted,dates,q,guess,{empty},1,payload,s.reader,wasm,s.notes))
        costs[kind]=dict(questions=len(q),returned=sum(map(len,gold)),checked_sets=len(cache_sets))
    tags=RepairStore(32);tags.append(leaves,truth)
    found={}
    for empty,wrong in cache_sets:
        keep={i:row for i,row in enumerate(rows) if i!=empty}
        proposed=licensed.predictions(s.reader,wasm,digest,sorted(keep),keep,True)
        guesses=[proposed.get(i,set()) for i in range(len(rows))]
        imp={i for i in range(8) if i!=empty and guesses[i]!=set(truth[i])}
        from universal_row_repair import decoded_labels
        width=sum(len(symbols(encode_names(truth[i]))) for i in imp|{empty})
        obj=tags.publish(8,erasures=1,errors=len(imp),lanes=5,payload=width,raw=1)
        restored,_=decoded_labels(guesses,{empty},len(imp),obj['tags'],obj['payload'])
        assert list(map(set,restored))==list(map(set,truth))
        for j,(a,b) in enumerate(zip([0,*dates],dates)):
            calc,_=manifest.from_leaves(digest,a,leaves[a:b],restored[a:b]);assert sha256(calc.statement()).hexdigest()==frames[j]
        found[empty]=sorted(imp)
    return dict(policy=digest.hex(),source_frame_hashes=frames,external_signed_size=baseline['signed_size'],
                mapping_cascades=found,roles=costs,raw_sheet_bytes=len(payload),reconstructed_native_issuer_pins=True)


def true_issuer():
    from licensed_projection_receiver import get_journal
    s=obtain('sabre',464);q=questions(s,'ordinary',False);suite=licensed.Workload(s,q)
    gold=wanted(s,q);leaves=[TreeHash.leaf(v) for v in s.raw];labels=[set(v) for v in s.labels]
    skip=sorted(set(range(1,len(leaves)))-suite.output)
    hole=skip[1];wrong=next(i for i in skip[2:] if labels[i]!=labels[i-1] and s.raw[i]!=s.raw[i-1])
    known={i:v for i,v in enumerate(s.raw) if i!=hole};known[wrong]=s.raw[wrong-1]
    predictions=licensed.predictions(s.reader,s.wasm,s.trust.policy,sorted(known),known,True)
    guessed=[predictions.get(i,set()) for i in range(len(leaves))]
    errors={i for i in range(len(leaves)) if i!=hole and labels[i]!=guessed[i]}
    assert wrong in errors
    payload=sum(len(symbols(encode_names(labels[i]))) for i in errors|{hole})
    db=RepairStore(max(8,payload,1+2*len(errors)));db.append(leaves,labels)
    fields=db.publish(len(leaves),erasures=1,errors=len(errors),lanes=5,payload=payload,raw=1,raw_errors=1)
    journal=get_journal('sabre','ordinary','ordinary',s.receipts['ordinary'].read_bytes())
    def read(q,orig,ws,rs=1,bodies=known):
        return source_projection('ordinary',s.trust,'ordinary',orig,suite.evidence,suite.ends,q,bodies,guessed,{hole},
                                 len(errors),sheet_wire(len(leaves),ws),s.notes,raw_errors=rs)
    ans,work=read(q,journal,fields);assert list(ans)==gold
    for part in ('payload','raw'):
        bad={k:[list(v) for v in val] if k!='payload' else list(val) for k,val in fields.items()}
        if part=='payload':bad[part][0]^=1
        else:bad[part][0][0]^=1
        reject(lambda:read(q,journal,bad))
    reject(lambda:read(q,journal[:-1]+bytes([journal[-1]^1]),fields))
    # Correct output bytes remain necessary even when the repaired digests are globally consistent.
    old=next(iter(suite.output));damaged=known.copy();damaged.pop(old)
    reject(lambda:read(q,journal,fields,bodies=damaged))
    return dict(missing=hole,stale=wrong,unknown_label_positions=sorted(errors),checked=work,bytes=len(sheet_wire(len(leaves),fields)),
                source_journal_sha256=sha256(journal).hexdigest(),matched_answers=len(ans))


if __name__=='__main__':
    result=dict(counter=original_runs(),issuer=true_issuer())
    (ROOT/'service-errors.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(result['issuer']['unknown_label_positions'])
