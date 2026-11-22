"""Verify an actual old native source state, continue the original mapper in its portable engine, and protect sparse historical windows."""

from base64 import b64encode
from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

import checkpoint_manifest as manifest
from check_shared_window_genesis import config
from check_source_extension import pinned
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import fork_checkpoint as chain
from licensed_record_projection import native_endpoints,validate_origin
from licensed_projection_receiver import get_journal
import manifest_window_control as early
import rank_source_windows as ranked
from ct_semantic_index import key_bytes
from packed_digit_runs import require
from rfc_source_batch import aligned_widths,fold
import shared_manifest_source as source
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from source_key_classes import partition,source_input
from wasm_state_profile import inspected


ROOT=Path('tmp/large-language-handoff-2026-11-22')
OLD=Path('tmp/large-original-source-2026-11-22')
PROFILES=Path('tmp/exact-wasm-transitions-2026-11-22')
NATIVE=OLD/'target/release/source_language_handoff'
PHYSICAL=OLD/'target/release/source_hybrid_replay'


def locations(case):
    _,trust,_,wasm,_,notes=config(case)
    registered,program,_,_=pinned(case,Path('tmp'))
    require(registered==trust,'different original registered source')
    return trust,program,wasm,notes


def old_queries(q,c,cut,state,suffix):
    names={x[3] for x in q};tail={k:sorted(suffix.get(k,())) for k in names}
    jobs={};guards={}
    for i,n,h,k,lo,hi,last,aux in q:
        if i<=cut:guards[i,n,h,aux]=[i,n,h,b'original-native-guard',0,0,False,aux]
        elif n<c:guards[cut,n,h,state.mapping]=[cut,n,h,b'original-raw-guard',0,0,False,state.mapping]
        inside=tail[k];a,b=bisect_left(inside,max(lo,c)),bisect_left(inside,hi)
        if lo<min(c,hi) and (not last or a>=b):
            key=k,lo,min(c,hi),last
            jobs[key]=[cut,c,state.raw,k,lo,min(c,hi),last,state.mapping]
    jobs[None]=[cut,c,state.raw,b'original-current-guard',0,0,False,state.mapping]
    return [*jobs.values(),*guards.values()],{k:i for i,k in enumerate(jobs) if k is not None}


class RawPrefix:
    """Events in the old prefix use authenticated aligned frame tiles, the suffix supplies original bytes."""
    def __init__(self,earlier,raw,start,requested):
        self.nodes={};self.roots={0:TreeHash.empty};self.n=0;self.peaks=[]
        def add(w,h):
            lo=self.n;self.n+=w
            while self.peaks and self.peaks[-1][1]==w:
                a,_,left=self.peaks.pop();require(a+w==lo,'different original tile partition')
                self.nodes[lo,w]=h;h=TreeHash.join(left,h);lo=a;w*=2
            self.nodes[lo,w]=h;self.peaks.append((lo,w,h))
        for m in earlier:
            require(self.n==m.base,'disconnected original prefix frame')
            for w,h in zip(aligned_widths(m.base,m.base+m.count),m.roots,strict=True):add(w,h)
            self.roots[self.n]=fold([h for _,_,h in self.peaks])
        require(self.n==start,'wrong true beginning of the portable continuation')
        self.leaves=[]
        for body in raw:
            h=TreeHash.leaf(body);self.leaves.append(h);add(1,h)
            if self.n in requested:self.roots[self.n]=fold([v for _,_,v in self.peaks])
        self.root=fold([v for _,_,v in self.peaks]);self.roots[self.n]=self.root

    def subroot(self,a,w):return self.nodes[a,w]


def candidate_labels(case,rows,wasm,journal,local):
    actual=local/'state.json';data=json.loads(actual.read_bytes());policy=journal[8:40]
    require(bytes.fromhex(data['original_journal'])==journal and sha256(wasm.read_bytes()).digest()==policy,'unapproved original mapper')
    profile=json.loads((PROFILES/case/'profile.json').read_bytes());known=list(range(8))
    require(profile['original']==policy.hex() and profile['globals']==known and profile['types']==['i32',*(['i64']*6),'i32'],
            'unregistered Wasm mutable state')
    observer=inspected(wasm.read_bytes(),known)
    require(sha256(observer).hexdigest()==profile['observer'],'different original state-only inspection exports')
    (local/'profile.json').write_text(json.dumps(profile));(local/'inspection.wasm').write_bytes(observer)
    (local/'rows.json').write_text(json.dumps([b64encode(v).decode() for v in rows]))
    subprocess.run([ROOT/'reader','--dir',local,'--mode','rv-handoff','--module',wasm,'--workers','1'],capture_output=True,check=True)
    labels=json.loads((local/'language-labels.json').read_bytes())
    return [tuple(k.encode() for k in ks) for ks in labels],json.loads((local/'language-run.json').read_bytes())


def read(case,q,packet,*,physical=False,native_issuer=False,observe=None,received_program=None,received_wasm=None):
    require(type(packet) is list and len(packet)==12 and packet[0]==b'LSraw001','unknown language source transfer')
    _,prefix,delta,oldhead,oldquery,oldsignal,oldreceipt,dates,layout,tape,newsignal,seed=packet
    require(seed in ('single','sparse','endorsed') and type(physical) is bool,'invalid original seed membership')
    trust,program,wasm,notes=locations(case)
    from checkpoint_service import State
    old=State.decode(oldhead);c=old.size;p=trust.rules()
    require(type(dates) is list and dates and dates[-1]>c and len(dates)<p.stride and c in dates,'invalid original application calendar')
    pins,held,_=genesis.public_request(dates,q)
    cut=dates.index(c)+1;n=dates[-1]
    require(layout in (0,1,2),'wrong suffix record layout')
    raw=genesis.records(tape,layout,n-c)
    with TemporaryDirectory() as tmp:
        local=Path(tmp)
        if received_program is not None:
            require(type(received_program) is bytes,'missing original source executable')
            program=local/'original.bin';program.write_bytes(received_program)
        if received_wasm is not None:
            require(type(received_wasm) is bytes and sha256(received_wasm).digest()==trust.policy,'different received original Wasm policy')
            wasm=local/'original.wasm';wasm.write_bytes(received_wasm)
        if seed=='endorsed':
            from check_source_cut_transport import restore
            require(oldreceipt==b'','redundant unverified original issuer disclosure')
            endorser=(ROOT/'language_source_authority.id').read_text().strip()
            (local/'endorsement.receipt').write_bytes(restore(prefix))
            command=[NATIVE,seed,trust.raw_image.hex(),endorser,program,local,local]
        else:
            if prefix.startswith(b'LSword01'):
                from check_source_cut_transport import transform
                require(len(prefix)>9,'invalid source prefix byte transform')
                prefix=transform(bytes((1,0,0,0))+prefix[9:],prefix[8],True)[4:]
            (local/'single-prefix.bin').write_bytes(prefix)
            command=[NATIVE,seed,trust.raw_image.hex(),program,local,local]
        if seed!='single':
            import language_patch_codec as compact_delta
            if delta.startswith(compact_delta.TAG):delta=compact_delta.decode(delta)
        (local/('memory.delta' if seed=='single' else 'memory.sparse')).write_bytes(delta)
        proc=subprocess.run(command,capture_output=True)
        require(proc.returncode==0,'original native cut or quiescent state failed: '+proc.stderr.decode(errors='replace')[-220:])
        native=json.loads(proc.stdout);journal=(local/'original.journal').read_bytes()
        require(len(journal)==84 and journal[:40]==b'CPCARRY1'+trust.policy and int.from_bytes(journal[40:48],'big')==c
                and int.from_bytes(journal[48:52],'big')==cut,'unrelated original normalized source checkpoint')
        ls,run=candidate_labels(case,raw,wasm,journal,local);require(len(ls)==len(raw),'incomplete original mapper continuation')
        tail=defaultdict(list)
        for j,names in enumerate(ls,c):
            for k in set(names):tail[k].append(j)
        oq,refs=old_queries(q,c,cut,old,tail);saved={}
        carry=source.Carry(trust,c,cut,journal[52:])
        earlier_signature=caps.decode(oldsignal) if type(oldsignal) is bytes and oldsignal else oldsignal
        require(type(newsignal) is list and len(newsignal)==2,'wrong new source signature evidence')
        external=signed.public_roots(trust.origin,newsignal[0],notes)
        if type(oldquery) is list and len(oldquery)==4 and oldquery[0]==b'LSrank01':
            _,share,extra,bits=oldquery
            require(type(share) is bool and type(extra) is list and all(key_bytes(v) for v in extra)
                    and extra==sorted(set(extra)),'bad old key hints')
            names=(set(tail) if share else set())|set(extra)
            if earlier_signature:
                partial,_=ranked.read('ordinary',carry,earlier_signature,oq,bits,notes,known_names=names,observed=saved)
            else:
                def continuing(size,h):
                    # The same receiver links these reconstructed original frame tiles through all later raw bytes
                    # to the genuine external signature before releasing an answer.
                    require((size,h)==(c,old.raw),'wrong old source before its full signed extension')
                    return external[0],external[1][external[0]]
                partial,_=ranked._read('ordinary',carry,oq,bits,continuing,known_names=names,observed=saved)
        else:
            partial=early.verify('ordinary',carry,earlier_signature,oq,oldquery,notes,observed=saved)
        projection=saved['projection'];require(projection.binary_views[-1]==old and [v.size for v in projection.binary_views[1:]]==dates[:cut],
                                                 'different actual issued source at the starting boundary')
        if seed=='endorsed':
            import binary_historical_control as binary
            store=config(case)[0]
            bi=bytes.fromhex((store.parent/'final-binary_issuances.id').read_text().strip())
            native_claim=b'BIclaim1'+bytes((2,p.bits))+p.scope+trust.raw_image+binary.genesis(p).wire()+projection.binary[1].wire()
            expected=b'LSauth01'+trust.raw_image+bytes.fromhex(native['native_split_merkle'])+bi+sha256(native_claim).digest()
            require((local/'endorsement.journal').read_bytes()==expected,'different independently authorized original BI/checkpoint instance')
        elif oldreceipt:
            claim=get_journal(case,'ordinary','ordinary',oldreceipt)
            validate_origin('ordinary',trust,'ordinary',claim,projection.binary[1],projection.binary[1].vm)
        frames=list(projection.manifests)
        tree=RawPrefix(frames,raw,c,set(pins)|set(dates))
        signed_n,_,_=signed.read_verified_prefix(tree,newsignal[1],external)
        require((signed_n,external[1][signed_n])==projection.binary[2:] and all(tree.roots.get(i)==h for i,h in pins.items() if i>=c),
                'wrong later origin, raw cutoff, or external indication')
        start=c;private=bytearray(b'\x01')
        for stop in dates[cut:]:
            left,right=start-c,stop-c
            m,_=manifest.from_leaves(trust.policy,start,tree.leaves[left:right],ls[left:right]);frames.append(m)
            if physical:
                d=source_input(start,raw[left:right],partition(ls[left:right]))
                private.extend(pack('>II',len(d),0)+d+bytes([stop<n]))
            start=stop
        views,end=native_endpoints('ordinary',trust,frames,tree)
        require(all(views[i].mapping==h for i,h in held.items()),'different supplied original native BI state')
        result=chain.source_journal(trust.policy,n,len(frames),end.vm)
        original_bi=None
        if native_issuer:
            import handoff_original_bi
            original_bi=handoff_original_bi.check(trust,frames,tree,result,end,local)
        if physical:
            require(seed=='single','native full-ISA control requires its complete original memory encoding')
            (local/'expected.journal').write_bytes(result);(local/'private.tape').write_bytes(private)
            cross=subprocess.run([PHYSICAL,'verify-one',trust.raw_image.hex(),program,'19','80000000000',local],capture_output=True)
            require(cross.returncode==0,'original full ISA continuation rejected candidate output');reference=json.loads(cross.stdout)
        else:reference=None
    answers=[]
    for _,_,_,k,lo,hi,last,_ in q:
        ps=tail.get(k,());a,b=bisect_left(ps,max(lo,c)),bisect_left(ps,hi)
        so=tuple((v,raw[v-c]) for v in ps[max(a,b-1) if last else a:b])
        need=(k,lo,min(c,hi),last);oldrows=tuple(partial[refs[need]]) if need in refs else ()
        answers.append(so or oldrows if last else oldrows+so)
    if observe is not None:observe.update(original_old_source=journal.hex(),derived_terminal=result.hex(),later_original_bi=end.wire().hex(),
                           old_native_independently_proved=bool(oldreceipt) or seed=='endorsed',source_abi=run,seed_check=native,original_rv=reference,original_issuer=original_bi,
                           checked_new_raw_records=len(raw),source_frames=len(frames),old_raw_and_native_guards=len(oq))
    return tuple(answers)
