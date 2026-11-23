"""Two genuine signed raw prefixes under a deliberately specified single-key stateful parity policy."""

from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import public,raw_prefix,location,go_link
from check_original_anchor_source import actual
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust,signed_link
import external_prefix_caps as caps
from first_reader_parity import Code,selector
import first_reader_parity_source as service
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
from rfc_catalog_query import consistency_path


AREA=Path('tmp/first-reader-parity-2026-11-23');ENTRY=Path(__file__).resolve()


def hash_result(v):return sha256(caps.encode(v)).digest()


def detached(mode,cfg,note,materials):
    with TemporaryDirectory() as td:
        d=Path(td);(d/'trust').write_bytes(cfg);(d/'note').symlink_to(note.resolve())
        for k,v in materials.items():(d/k).write_bytes(v)
        run=subprocess.run([sys.executable,ENTRY,'child',mode],cwd=d,capture_output=True)
        require(run.returncode==0,run.stderr.decode(errors='replace'));return run.stdout


def receive(action):
    read=lambda k:Path(k).read_bytes()
    trust=Trust(*caps.decode(read('trust')));note=Path('note').resolve()
    if action=='enroll':
        n,m,raw,sig,mode,basis=transport(read('packet'));state=service.enroll(trust,n,m,raw,sig,note,mode,basis)
        return caps.encode(state)
    if action=='read':
        ctx,proof=transport(read('packet'));return hash_result(service.read(trust,read('pin'),caps.decode(read('state')),ctx,proof,note))
    n,m,raw,sig,ctx=transport(read('packet'));return hash_result(service.direct(trust,n,m,raw,sig,ctx,note))


def run(case,end,m):
    # Geometry, admissible tariff and every retained advice bit are fixed before accessing the successor.
    graph,trust,_,_,note=public(case);cfg=(graph/'trust').read_bytes()
    old,_=raw_prefix(case);n=len(old);sig=caps.decode((location(case)/'early.signature').read_bytes())
    oldtree,front,old_off=service.early(trust,n,old,sig,note)
    price,limit,profiles=service.geometry(tuple(map(len,old)),m,tuple((a,w) for a,w,_ in front))
    states={};stats={}
    for tag,g in profiles.items():
        setup,codec=best_transport([n,m,old,sig,tag,g])
        blob=detached('enroll',cfg,note,dict(packet=setup))
        state=caps.decode(blob);states[tag]=state
        require(state==service.enroll(trust,n,m,old,sig,note,tag,g),'different causal setup')
        c=Code(m,g,price)
        worst=max(v[0] for v in c.best.values())
        if tag=='native-cover':require(worst<=limit,'cover fails its advertised worst-case byte budget')
        histogram=[]
        for a in range(1<<m):
            e,_=c.correction(a);histogram.append(price[e])
        stats[tag]=dict(advice_bits=len(g),literal_advice_bytes=len(state[-1]),verified_state_bytes=len(blob),setup_bytes=len(setup),
             setup_codec=codec,all_selectors_worst_native_bytes=worst,all_selectors_mean_native_bytes=sum(histogram)/len(histogram),
             all_selectors_zero_old_bytes=histogram.count(0),public_basis_cbor_bytes=len(caps.encode(g)))
    # The two external signed checkpoints are also checked for consistency, not merely their short common data prefix.
    s,_,_,later_sig=actual(case,end);require(s.raw[:n]==tuple(old),'inconsistent independently stored old materials')
    target=s.views['ordinary'][-1];new_off=signed_link(trust.origin,later_sig,target,note)
    link=[] if old_off==new_off else go_link(location(case),'operator-extension',later_sig[0],*old_off,False)
    row=s.raw[n];ctx=[end,target.raw,later_sig,consistency_path(s.tree.at(end),n+1),link,row]
    want=service.direct(trust,n,m,old,sig,ctx,note);expected=hash_result(want);q=selector(row,m)
    direct,codec=best_transport([n,m,old,sig,ctx])
    require(detached('raw',cfg,note,dict(packet=direct))==expected,'complete two-origin direct replay mismatch')
    for mode,state in states.items():
        proof=service.send(state,row,oldtree,old);packet,transport_mode=best_transport([ctx,proof])
        pin=service.anch(state)
        require(detached('read',cfg,note,dict(packet=packet,pin=pin,state=caps.encode(state)))==expected,'changed independent original answer')
        need,coef=service.pick(m,state[11],q,service.settings(state)[-1]);cost=sum(map(len,proof[1]))+len(proof[2])
        require(cost==price[need],'native proof actual wire components do not match the exact tariff')
        stats[mode].update(actual_original_positions=need.bit_count(),transmitted_original_rows=len(proof[1]),selected_raw_bytes=sum(map(len,proof[1])),
            actual_sha_frontier_bytes=len(proof[2]),native_raw_and_hash=cost,full_warm_signed_bytes=len(packet),warm_codec=transport_mode,
            old_position_mask=need,used_advice=coef)
        if proof[1]:
            bad=caps.decode(caps.encode(proof));bad[1][0]=bytes([bad[1][0][0]^1])+bad[1][0][1:]
            try:service.read(trust,pin,state,ctx,bad,note)
            except ValueError:pass
            else:raise AssertionError('accepted falsified earlier raw body')
    bad=ctx[:];bad[-1]=row+b'x'
    try:service.read(trust,service.anch(states['native-cover']),states['native-cover'],bad,service.send(states['native-cover'],row,oldtree,old),note)
    except ValueError:pass
    else:raise AssertionError('accepted altered later selector')
    result=dict(case=case,original_prefix=n,old_signal_rows=m,earlier_operator_size=old_off[0],later_operator_size=new_off[0],
        earlier_raw_root=oldtree.at(n).root.hex(),successor_raw_root=s.tree.at(n+1).root.hex(),source_end_used_for_later_signature=end,
        early_anchor_words=len(front),old_length_metadata_bytes=len(caps.encode(list(map(len,old)))),selector_bits=m,selector=q,
        exact_original_answers=len(want),actual_original_selector_bytes=len(row),authenticated_answer_sha256=expected.hex(),
        physical_target=limit,admissible_supports=sum(x<=limit for x in price),direct_no_enrollment_both_signed_bytes=len(direct),
        direct_codec=codec,plans=stats,scope='genuine signed original bytes, new stated parity mapper, original BI/BG2 semantics not asserted')
    AREA.mkdir(exist_ok=True,parents=True);(AREA/(case+'-signed.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,old_off[0],new_off[0],limit,[(k,v['advice_bits'],v['native_raw_and_hash'],v['full_warm_signed_bytes']) for k,v in stats.items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case');p.add_argument('end',nargs='?',type=int)
    p.add_argument('--signals',type=int,default=15);a=p.parse_args()
    if a.action=='child':sys.stdout.buffer.write(receive(a.case))
    else:run(a.case,a.end,a.signals)
