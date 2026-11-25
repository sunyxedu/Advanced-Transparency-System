"""Bind the new temporal experiment to actual original issuance calendars, raw rows and verified pins."""

from base64 import b64decode
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import zlib

from check_ct_certified_service import policy
from check_epoch_owner_fences import clock_for,ordinary,scheduled
from check_epoch_owner_groups import pending_before
from check_shared_window_genesis import config
from check_signed_aided_archive import stock
from check_signed_native_hard import BASE,ORIGIN,scope_fields
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from epoch_owner_fences import Appointments,Compact,FenceAudit,read_slices
from epoch_owner_groups import Map,owner_truth,read_lookup
from epoch_owner_service import build,read
from epoch_owner_timing import appointment,closure,hashed,ready_cover
from external_prefix_caps import decode,encode
from native_signed_archive import Issued,layout
from original_extension_indexes import build_case
from public_repair_service import unwire
from rank_page_cover import Directory


def packed(x):
    data=encode(x)
    return min(len(data),len(zlib.compress(data,9)))


def external(case,end):
    d=build_case(case,end,verified=True)
    cuts=[v.size for v in d.views['ordinary'][1:]]
    root=Path('tmp/large-original-source-2026-11-22')/case/str(end)
    file=root/'published'/str(len(cuts))/'source.receipt'
    src=dict(raw_count=len(d.raw),raw_bytes=sum(map(len,d.raw)),
             signed_external_link_bytes=len(encode(d.signature)),policy_sha=d.trust.policy.hex(),
             true_CARRY_bytes=file.stat().st_size,verified_BI_bytes=d.receipts['ordinary'].stat().st_size,
             verified_BG2_bytes=d.receipts['grouped'].stat().st_size)
    scope=hashed(b'EtScope1',b'fences',d.trust.policy,sha256(file.read_bytes()).digest(),d.signature,cuts)
    return d.raw,d.labels,cuts,d.tree,scope,src


def signed_local():
    h=8
    b=BASE/'256'
    folder=b/'batch1'
    keys,_=layout(h)
    table={q:i for i,q in enumerate(keys)}
    source=json.loads(subprocess.check_output([b/'build/raw-issuer','verify',b/'input.key'],input=(b/'input.note').read_bytes()))
    rows=decode((b/'rows.cbor').read_bytes())
    assert source['Origin']==ORIGIN and source['Size']==len(rows)
    tree=Directory(TreeHash,True)
    for body in rows:
        tree.append_leaf(TreeHash.leaf(body))
    assert tree.root()==b64decode(source['Hash'],validate=True)
    _,trust,_,wasm,reader,_=config('go')
    labels=[]
    with policy(reader,wasm,trust.policy) as apply:
        for i in range(0,len(rows),64):
            labels.extend(apply(rows[i:i+64]))
    positions=[table[ids[0]] for ids in labels if len(ids)==1]
    assert len(positions)==len(rows)
    original=unwire((folder/'stock.wire').read_bytes())
    testmap=Issued(h)
    cuts,frames,pins=[],[],[]
    start=0
    for f in original:
        stop=f['Size']
        m,r=testmap.append(rows[start:stop],positions[start:stop])
        ref=f['Windows'][keys[0].decode()]
        hair=b64decode(ref['Keys'],validate=True).split(b'\n\n',1)[1]
        assert scope_fields(hair)==(stop,r,m) and tree.at(stop).root==r
        pin=dict(Size=stop,Map=m.hex(),Raw=r.hex())
        frames.append(dict(**pin,Windows={keys[0].decode():ref}))
        pins.append(pin)
        cuts.append(stop)
        start=stop
    count=stock(pins,frames,(b/'build/offline').resolve(),(folder/'output.key').resolve())
    scope=hashed(b'EtScope1',b'fences',trust.policy,tree.root(),pins)
    return rows,labels,cuts,tree,scope,dict(raw_count=len(rows),raw_bytes=sum(map(len,rows)),
            policy_sha=trust.policy.hex(),existing_local_original_scopes=count,local_raw_note_bytes=(b/'input.note').stat().st_size,
            existing_verified_output_wire_bytes=(folder/'stock.wire').stat().st_size)


def exercise(case,end=None):
    raw,labels,cuts,tree,scope,origin=signed_local() if case=='local' else external(case,end)
    folders=[]
    accounts=defaultdict(dict)
    first={}
    for k,stop in enumerate(cuts,1):
        entries=defaultdict(list)
        for pos in range(cuts[k-2] if k>1 else 0,stop):
            for name in set(labels[pos]):
                q=route(name).to_bytes(32,'big')
                entries[q].append((pos,TreeHash.leaf(raw[pos])))
        folders.append(entries)
        for q,items in entries.items():
            accounts[q][k]=items
            first.setdefault(q,k)
    arc=Compact(folders)
    trace=clock_for(arc,scope,lambda t:(cuts[t-1],tree.at(cuts[t-1]).root))
    reveals={}
    replay=FenceAudit(scope,lambda e,s,i:reveals[e,s,i])
    tariff,work=Counter(),Counter()
    gossip={}
    for t,stop in enumerate(cuts,1):
        trace.advance(t)
        notices=trace.rows[t]
        f=[arc.fences[e,s][i] for (kind,e,s,i),_ in notices if kind in ('cell','atom')]
        disclosure=encode([t,stop,tree.at(stop).root,notices,f])
        epoch,n,rr,r,extras=decode(disclosure)
        assert (epoch,n,rr)==(t,stop,tree.at(stop).root)
        coords=[(e,s,i) for (kind,e,s,i),_ in r if kind in ('atom','cell')]
        reveals.update(zip(coords,extras,strict=True))
        canonical=replay.accept(epoch,n,rr,r)
        assert canonical.digest()==trace.tips[t].digest()
        gossip[t]=canonical.digest()
        tariff['public_audit_bytes']+=len(disclosure)
        tariff['max_public_audit_bytes']=max(tariff['max_public_audit_bytes'],len(disclosure))

    # Validate every actually allocated member of every ready original time
    # catalogue, deduplicating a repeated owner's multiple occurrences in it.
    appointments=set()
    completions=set()
    hint_contacts=set()
    for (e,s) in sorted(trace.closed):
        now=closure(e,s)
        cohort=[q for q in accounts if arc.group(e,s,q) is not None]
        ordinary_map=Map([(q,arc.group(e,s,q),1) for q in cohort])
        for q in cohort:
            i,f,g,proof=arc.lookup(e,s,q)
            target=owner_truth(accounts[q],e,s)
            assert target.ref==g.ref
            true_mass=min(len(folders[k-1]) for k in accounts[q] if e-s<k<=e)
            max_steps=(32*s.bit_length()**4*true_mass).bit_length()+2
            header,stamp=scheduled(trace,now,e,s,q,i,f,gossip)
            owner=Appointments(scope,q)
            date=owner.reserve(e,e,s,i,target.ref,true_mass)
            owner.receive(trace.tips[date],gossip[date],e,s,f,stamp,proof)
            assert owner.resolve(trace.tips[now],gossip[now],e,s)==target.ref and not owner.pending
            h2,fb=ordinary(trace,now,e,s,q,i,f)
            assert header==h2 and read_slices(header,q,proof,max_steps=max_steps)==target.ref
            orig,bp=ordinary_map.lookup(q)
            assert read_lookup(ordinary_map.root,q,bp)==orig.ref==g.ref
            tariff['owner_scheduled_wire_bytes']+=packed([i,f,stamp,proof])
            tariff['owner_current_only_wire_bytes']+=packed([i,f,fb,proof])
            tariff['owner_granted_bare_dictionary_bytes']+=packed(bp)
            tariff['owner_best_available_wire_bytes']+=min(packed([0,i,f,stamp,proof]),packed([1,i,f,fb,proof]))
            appointments.add((q,appointment(e,s,i)))
            completions.add((q,now))
            if len(arc.fences[e,s])>1:
                hint_contacts.add((q,e))
                tariff['hint_request_reply_bytes']+=len(encode([[e,s,q],i]))
            work['owner_positive_catalogues']+=1
            work['served_original_occurrence_visits']+=g.ref[0]
    work['distinct_owner_ticket_dates']=len(appointments)
    work['distinct_owner_closing_checks']=len(completions)
    work['distinct_extra_ticket_dates']=len(appointments-completions)
    work['distinct_hint_contact_dates']=len(hint_contacts)
    for q,date in appointments|completions:
        pin=trace.tips[date]
        n=len(encode([pin.scope,pin.epoch,pin.raw_size,pin.raw,pin.batch,pin.forest,pin.previous]))
        tariff['gossip_head_body_bytes_if_none_already_held']+=n
        if (q,date) not in completions:
            tariff['extra_gossip_head_body_bytes_beyond_closing_checks']+=n

    for q,fst in first.items():
        initial=ready_cover(fst-1)
        late=pending_before(fst,len(cuts))
        for name,coords in [('initial',initial),('pending_prebirth',late)]:
            for e,s in coords:
                t=fst-1 if name=='initial' else closure(e,s)
                i,f,g,proof=arc.lookup(e,s,q)
                h,fb=ordinary(trace,t,e,s,q,i,f)
                assert g is None and read_slices(h,q,proof) is None
                work[name+'_guards']+=1
                tariff[name+'_current_head_bytes']+=packed([i,f,fb,proof])

    keys=sorted(accounts)
    absent=hashed(b'absent',scope)
    assert absent not in accounts
    relevant=range(1,len(cuts)+1) if case!='local' else sorted({1,2,3,64,128,256,257,384,512,len(cuts)})
    for t in relevant:
        stop=cuts[t-1]
        frequent=max(keys,key=lambda q:sum(len(v) for v in accounts[q].values()))
        for q in {absent,keys[(t*13)%len(keys)],frequent}:
            for lo in sorted({0,stop//2}):
                for latest in (False,True):
                    packet=build(arc,trace,cuts,tree,raw,t,q,lo,stop,latest)
                    result=read(trace.tips[t],cuts,q,lo,stop,latest,decode(encode(packet)))
                    expected=sorted((p,raw[p]) for entries in accounts.get(q,{}).values() for p,_ in entries if lo<=p<stop)
                    assert list(result)==(expected[-1:] if latest else expected)
                    if work['true_historic_queries']==0:
                        bad=decode(encode(packet))
                        bad[1].pop()
                        try:
                            read(trace.tips[t],cuts,q,lo,stop,latest,bad)
                        except ValueError:
                            pass
                        else:
                            raise AssertionError('omitted ready time interval accepted')
                    work['true_historic_queries']+=1
                    work['returned_originals']+=len(result)
                    tariff['raw_body_bytes']+=sum(len(z) for _,z in result)
                    tariff['postenrollment_complete_query_bytes']+=packed(packet)
                    tariff['original_RFC_multiproof_bytes']+=len(packet[-1])
    proper={}
    frontier=list(arc.incarnations.values())
    while frontier:
        g=frontier.pop()
        if id(g) in proper:
            continue
        proper[id(g)]=g
        if g.left is not None:
            frontier.extend((g.left,g.right))
    return dict(case=case,origin=origin,original_release_count=len(cuts),raw_rows=len(raw),
        actual_distinct_source_keys=len(accounts),normalized_occurrences=sum(len(v) for era in folders for v in era.values()),
        issuer_sparse_group_heads=len(arc.incarnations),all_retained_occurrence_nodes=len(proper),
        publisher_distinct_ID_visits=arc.publisher_ids,
        retained_rank_u64s=sum(len(c.words)+len(c.total) for pair in arc.routes.values() for c in pair),
        retained_microblocks=sum(m.blocks for m in arc.maps.values()),retained_frozen_slots=sum(map(len,arc.fences.values())),
        maximum_issued_slots=max(map(len,(arc.fences[c] for c in trace.closed))),
        ephemeral_go_benchmark=case=='local',**trace.counts,**work,**tariff)


if __name__=='__main__':
    print(json.dumps(exercise(sys.argv[1],int(sys.argv[2]) if len(sys.argv)>2 else None),indent=2))
