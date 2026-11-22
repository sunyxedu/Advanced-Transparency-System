"""Cold and retained-state experiments for a genuine earlier cover when the later mapper proof is unavailable."""

import argparse
from base64 import b64decode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter
from types import SimpleNamespace

from check_ct_certified_service import policy
from check_derived_source_cut import pack,unpack
from check_extended_source_queries import questions
from check_extension_crossover import brotli_bytes
from check_mixed_cover_suffix import crossing,installed
from check_pascal_source_queries import reject
from check_source_extension import pinned
import checkpoint_manifest as manifest
import covering_history as cv
import causal_cover_source as causal
import external_prefix_caps as caps
import fork_checkpoint as carry
import mixed_earlier_cover as mixed
import mixed_physical_suffix as phys
import mixed_source_frames as frames
from packed_digit_runs import require
import raw_window_replay as raw_replay
import shared_window_genesis as genesis
import shared_window_genesis_head as signed


def _read(root,history,large,request,msg):
    m,_=installed('go',root,history);ask=unpack(request)
    require(type(ask) is list and len(ask)==4 and ask[0]==b'MXrawask' and type(msg) is list and len(msg)==4,'invalid source query exchange')
    tag,old,auth,body=msg;origin=phys.open_earlier(m.s,m.image,old)
    require(ask[1:3]==body[1:3] and tag in (b'MXphys01',b'MXheld01'),'wrong signed raw suffix horizon')
    program=pinned('go',root)[1]
    return phys.read(m.s,ask[3],origin,body,auth if tag==b'MXphys01' else None,program,large/'target/release/source_hybrid_replay',
                     terminal_receipt=auth if tag==b'MXheld01' else None)


def cold(root,history,large,request,response):return _read(root,history,large,request,unpack(response))


def cached(root,history,large,request,response,context,authority):
    packet=unpack(response)
    require(type(packet) is list and len(packet)==5 and packet[0]==b'MXreuse1'
            and packet[2:4]==[sha256(caps.encode(context)).digest(),sha256(caps.encode(authority)).digest()],
            'different or unavailable cached original state')
    return _read(root,history,large,request,[packet[1],context,authority,packet[4]])


def stateful(root):
    loc=root/'exact-wasm-transitions-2026-11-22/counter';rows=[b64decode(v,validate=True) for v in json.loads((loc/'rows.json').read_text())]
    wasm=loc/'original.wasm';policy_hash=sha256(wasm.read_bytes()).digest()
    s=SimpleNamespace(reader=root/'ct-semantic-vm-2026-11-18/reader-policy',wasm=wasm,trust=SimpleNamespace(policy=policy_hash))
    for cut in (13,17,21,4,1):
        with policy(s.reader,wasm,policy_hash) as original:
            early=original(rows[:cut]);true=original(rows[cut:])
        with policy(s.reader,wasm,policy_hash) as reset:guess=reset(rows[cut:])
        if guess!=true:break
    else:raise AssertionError('genuine persistent counter must differ after reset')
    before,_=manifest.make(policy_hash,0,rows[:cut],early);source,_=manifest.make(policy_hash,cut,rows[cut:],true)
    old=carry.append(carry.EMPTY_CHAIN,before.statement());expected=carry.append(old,source.statement())
    inferred,wrong,_=frames.derive(s,cut,rows[cut:],[len(rows)-cut],old,1,None);assert wrong!=expected
    grouped=[];keys={}
    from ct_balance_log import route
    for i,items in enumerate(true):
        for k in set(items):keys.setdefault(route(k),[]).append(i)
    for k,_ in source.rows:grouped.append([k.to_bytes(32,'big'),keys[k]])
    corrected,actual,_=frames.derive(s,cut,rows[cut:],[len(rows)-cut],old,1,[grouped]);assert actual==expected and inferred!=corrected
    return dict(real_wasm_sha256=policy_hash.hex(),cut=cut,records=len(rows),different_reset_outputs=sum(a!=b for a,b in zip(guess,true,strict=True)),
                wrong_original_frame_chain_rejected=True,corrected_annotations_match_original=True,
                original_runtime_test=True,separate_counter_stock_receipt=False)


def run(out,root,history,large):
    end=144;m=mixed.setup('go',end,root,history);s=m.s;old,cover,issuer,ctx=phys.earlier(history,root)
    origin=phys.open_earlier(old,issuer,ctx);program=pinned('go',root)[1];tool=large/'target/release/source_hybrid_replay'
    folder=out/'go144-lag';folder.mkdir(exist_ok=True,parents=True)
    active=(history/'go/144/live-raw/receipt').read_bytes();terminal=(large/'go/144/published/4/source.receipt').read_bytes()
    sets={'cross':crossing(s,'ordinary',128),'rare':questions(s,'ordinary',False),'all':s.requests['ordinary']}
    results={}
    for k,q8 in sets.items():
        req=[row[1:7] for row in q8];ask=pack([b'MXrawask',end,s.tree.at(end).root,req]);truth=tuple(raw_replay.answers(s.raw,s.labels,req))
        chosen={}
        for explicit in ((False,True) if k=='cross' else (False,)):
            packet,state=phys.build(m,old,cover,req,large,explicit);tag='rows' if explicit else 'guess'
            for name,authority in [('physical',state),('later-source',terminal)]:
                sent=packet if name=='physical' else [*packet[:7],[0,None],packet[-1]]
                msg=[b'MXphys01' if name=='physical' else b'MXheld01',ctx,authority,sent];wire=pack(msg);t=perf_counter()
                answers,meta=cold(root,history,large,ask,wire);dt=perf_counter()-t;assert tuple(answers)==truth
                owned=pack([b'MXreuse1',msg[0],sha256(caps.encode(ctx)).digest(),sha256(caps.encode(authority)).digest(),sent]);
                selected=pack([authority,sent])
                chosen[name+'-'+tag]=dict(cold_bytes=len(wire),early_cover_context_preinstalled_bytes=len(selected),
                    early_cover_and_seam_preinstalled_bytes=len(owned),suffix_only_bytes=len(pack(sent)),
                    cold_checked_seconds=dt,source_journal=meta['source_journal'],prefix_outputs=meta['prefix_outputs'],suffix_outputs=meta['suffix_outputs'],
                    actual_native=meta['physical'],root_link_bytes=len(caps.encode(packet[3])),tail_records=len(packet[5]),
                    raw_bytes=sum(map(len,packet[5])),input_class_bytes=len(sent[7][1]) if sent[7][1] is not None else 0)
                if k=='cross' and not explicit:
                    (folder/(name+'.question')).write_bytes(ask);(folder/(name+'.wire')).write_bytes(wire)
                    (folder/(name+'.cached')).write_bytes(owned)
                    assert tuple(cached(root,history,large,ask,owned,ctx,authority)[0])==truth
                    reject(lambda:cached(root,history,large,ask,owned,ctx,b'foreign cached state'))
            if k=='cross' and not explicit:
                broken=deepcopy(state);broken[1]=broken[1][:-1]+bytes([broken[1][-1]^1])
                reject(lambda:phys.read(old,req,origin,packet,broken,program,tool))
            if k=='cross' and explicit:
                bad=deepcopy(packet);bad[6]=[[]];bad[7]=[0,None];reject(lambda:phys.read(old,req,origin,bad,None,program,tool,terminal_receipt=terminal))
        link=signed.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True)
        rawctx=caps.encode([active,link]);ap,w=causal.opened('raw',s.trust,m.image,None,s.host,s.notes,req,rawctx)
        proof=cv.build(s,m.frames,m.covers,'raw',req,early=True,shared=True,known_live=True)
        assert tuple(cv.read('raw',ap,req,proof,live_max=w))==truth
        chosen['actual-terminal-raw-cover']=dict(cold_bytes=len(pack([active,link,proof])),held_source_bytes=len(pack(proof)))
        evidence,disclosed=raw_replay.material(s.trust,s.signature,s.tree,s.raw,s.notes,req);standard,_=genesis.pack(evidence,disclosed,None)
        assert tuple(raw_replay.read(s.trust,s.reader,s.wasm,s.notes,req,standard))==truth
        _,_,count=raw_replay.sizes(req);evidence,raw,module=genesis.unpack(standard,count)
        br=min((b'GRB'+bytes([i])+brotli_bytes(caps.encode([evidence,genesis.record_tape(raw,i),module]),compress=True) for i in range(3)),key=len)
        expanded=genesis.TAG+br[3:4]+brotli_bytes(br[4:],compress=False)
        assert tuple(raw_replay.read(s.trust,s.reader,s.wasm,s.notes,req,expanded))==truth
        chosen['direct-signed-stateful-genesis']=dict(cold_bytes=min(len(br),len(standard)),standard_bytes=len(standard),actual_raw_replayed=count)
        results[k]=dict(questions=len(req),answer_positions=sum(map(len,truth)),variants=chosen)
    return dict(case='go',end=144,earlier_certified_cover=128,approved_early_cover=issuer.hex(),original_stateful=old.trust.raw_image.hex(),
                earlier_cover_bytes=len(ctx[0]),original_systemsplit=223154,complete_state_delta=90156,actual_signed_size=s.sources['ordinary'][2],
                query_scope='raw checksum pins plus original mapper key windows; no later auxiliary issuance promised by the physical variant',
                stateful_reset=stateful(root),results=results)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,default=Path('tmp'))
    p.add_argument('--history',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    p.add_argument('--source',type=Path,default=Path('tmp/large-original-source-2026-11-22'));p.add_argument('--out',type=Path,default=Path('tmp/mixed-source-covers-2026-11-22'))
    p.add_argument('--read',nargs=2,type=Path);a=p.parse_args()
    if a.read:
        answers,meta=cold(a.root,a.history,a.source,*(v.read_bytes() for v in a.read));res=dict(questions=len(answers),returned=sum(map(len,answers)),answers=sha256(caps.encode(answers)).hexdigest(),meta=meta)
    else:res=run(a.out,a.root,a.history,a.source)
    print(json.dumps(res,sort_keys=True))
