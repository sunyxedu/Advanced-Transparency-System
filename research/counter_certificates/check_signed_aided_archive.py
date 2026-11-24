"""Test coded sibling recovery at separately signed native VIndex heads on the same appended rows."""

import argparse
from base64 import b64decode, b64encode
from collections import Counter, defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time_ns

from check_ct_certified_service import policy as wasm_policy
from check_shared_window_genesis import config
from check_signed_native_hard import BASE, ORIGIN, audit_output_prefixes, hashes, scope_fields, service_packet
from client_aided_merkle_history import Policy, Publisher, verify
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from native_archive_orbit import boundaries
from native_signed_archive import Issued, layout, temporal, unpack_proof
from packed_digit_runs import require
from public_repair_service import unwire, wire as transfer
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency
from vindex_external_audit import mpt_join, mpt_leaf
from vindex_history import HEADER, Page, fold, verify_raw_records


def selected(height, f, pattern):
    n = 1 << height
    if pattern == 'sparse':
        return tuple(range(0, n, n//8))
    if pattern == 'aligned':
        holes = set(range(f))
    elif pattern == 'cherries':
        holes = {2*(2*i)+k for i in range(f//2) for k in (0,1)}
    else:
        require(pattern == 'buried' and f in (8,16), 'unknown query fixture')
        holes = set(range(f//2)) | {n//2,n//2+1,3*n//4,3*n//4+1}
        if f == 16:
            holes.update(range(n//4,n//4+4))
    require(len(holes) == f, 'different genuine missing set')
    return tuple(i for i in range(n) if i not in holes)


def make_policy(height, f, batch, name):
    if name in ('bottom-1','bottom-2','literal-zero-extra'):
        pol = Policy(height, f, batch, mode='literal')
        d = f.bit_length()-1 if name == 'literal-zero-extra' else int(name[-1])
        pol.kinds = ['literal' if 1 <= j <= d else 'leaves' for j in range(height)]
        return pol
    return Policy(height, f, batch, mode=name)


def encode_history(history):
    """Use dense fixed-width syndrome epochs and sorted dated, literal native incarnations."""
    out = []
    for j, kind in enumerate(history.policy.kinds):
        if kind == 'literal':
            files = []
            for i, (dates, words) in sorted(history.literal[j].items()):
                files.append([i,b''.join(t.to_bytes(8,'big') + w for t,w in zip(dates,words,strict=True))])
            out.append([j,files])
        elif kind == 'checks' and history.policy.widths[j]:
            out.append([j,b''.join(b''.join(words) for words in history.checks[j])])
    return len(cbor.encode(out))


def stock(pins, frames, offline, out_key):
    with TemporaryDirectory() as td:
        scopes=Path(td)/'scopes';scopes.write_text(json.dumps(pins))
        return json.loads(subprocess.check_output([offline,out_key,scopes,ORIGIN],input=json.dumps(frames).encode(),cwd=td))


def decode_response(keys,bits,request,received,terminal):
    end,sel,rb,mb,f,batch,mode=request
    note,size,raw_root=terminal
    tag,tariff,origin,binding,payload,histories,records,rawproof,cpath=unwire(received)
    require(tag==b'ORmds001' and tariff==[f,batch,mode] and origin==note and
            scope_fields(binding)==(end,rb,mb),'unlicensed projected original scope')
    verify_consistency(end,size,rb,raw_root,hashes(cpath))
    require(len(histories)==len(sel),'missing selected historical result')
    positions=tuple(sorted({x for pp in histories for x in pp}))
    received_rows=dict(verify_raw_records(end,rb,positions,tuple(records),hashes(rawproof)))
    pages=[];values=[]
    for pp in histories:
        body=HEADER+b'\npreceding 0\n\n'+b''.join(str(p).encode()+b'\n' for p in pp)
        page=Page.parse(body,0,end)
        values.append(fold(page.frontier(page.end)[0]));pages.append(body)
    leaves={i:mpt_leaf(keys[i],v) for i,v in zip(sel,values,strict=True)}
    def join(j,i,left,right):
        return mpt_join(bits[j],left,right)
    policy=Policy(len(bits)-1,f,batch,mode=mode)
    _,sides=verify(policy,mb,leaves,payload,join,collect=True)
    answer=tuple(tuple((p,received_rows[p]) for p in row) for row in histories)
    # Optional differential: derive ordinary native point bytes for the external unmodified client.
    candidate,paths,_=unpack_proof(keys,bits,sel,values,hashes(sides))
    require(candidate==mb,'differential native verifier failed')
    windows={}
    for i,v,path,body in zip(sel,values,paths,pages,strict=True):
        point=b'c2sp.org/tlog-vindex-keys@v1\nproof '+b64encode(path)+b'\n'+keys[i]+b' '+b64encode(v)+b'\n\n'+binding
        windows[keys[i].decode()]=dict(Keys=b64encode(point).decode(),Pages=[b64encode(body).decode()])
    scope=dict(Size=end,Raw=rb.hex(),Map=mb.hex())
    return scope,dict(**scope,Windows=windows),sha256(cbor.encode(answer)).digest(),sides


def detached(height, issuer, offline):
    key=Path('input.key').resolve()
    items=cbor.decode(Path('panels').read_bytes())
    note=unwire(items[0][1])[2]
    signed=json.loads(subprocess.check_output([issuer,'verify',key],input=note))
    terminal=note,signed['Size'],b64decode(signed['Hash'],validate=True)
    keys,bits=layout(height);frames=[];pins=[];answers=[]
    for query,packet in items:
        scope,frame,answer,_=decode_response(keys,bits,query,packet,terminal)
        pins.append(scope);frames.append(frame);answers.append(answer)
    checked=stock(pins,frames,offline,Path('output.key').resolve())
    return dict(answers=sha256(b''.join(answers)).hexdigest(),checks=checked,panels=len(items))


def check(height=8, batch=4, cpu=74):
    os.sched_setaffinity(0,{cpu})
    base = BASE / str(1<<height)
    folder = base / ('batch'+str(batch))
    issuer = (base / 'build/raw-issuer').resolve()
    offline = (base / 'build/offline').resolve()
    raw_key = (base/'input.key').resolve()
    out_key = (folder/'output.key').resolve()
    note = (base/'input.note').read_bytes()
    signed = json.loads(subprocess.check_output([issuer,'verify',raw_key],input=note))
    require(signed['Origin'] == ORIGIN, 'wrong synthetic signed raw source')
    rows = cbor.decode((base/'rows.cbor').read_bytes())
    original = unwire((folder/'stock.wire').read_bytes())
    keys, bits = layout(height)
    table = {k:i for i,k in enumerate(keys)}
    _, trust, _, wasm, driver, _ = config('go')
    mapped = []
    with wasm_policy(driver,wasm,trust.policy) as mapper:
        for i in range(0,len(rows),64):
            for named in mapper(rows[i:i+64]):
                require(len(named) == 1 and named[0] in table, 'wrong original raw-to-key mapping')
                mapped.append(table[named[0]])
    raw = Directory(TreeHash,True)
    for row in rows:
        raw.append_leaf(TreeHash.leaf(row))
    require(raw.root()==b64decode(signed['Hash'],validate=True) and raw.count==signed['Size']==len(mapped),
            'wrong independently signed input')
    d = len(keys)
    dates = [row['Size'] for row in original]
    chosen_dates = [2*d+batch,3*d,4*d]
    old = Issued(height)
    start = 0
    holds = {}
    pins, anchor = [], []
    for row in original:
        end = row['Size']
        m, r = old.append(rows[start:end],mapped[start:end])
        require(row['Map']==m.hex() and row['Raw']==r.hex()==raw.at(end).root.hex(), 'different signed history')
        ref = row['Windows'][keys[0].decode()]
        binding = b64decode(ref['Keys'], validate=True).split(b'\n\n',1)[1]
        require(scope_fields(binding)==(end,r,m),'corrupt scope')
        holds[end] = (r,m,binding)
        pub = dict(Size=end, Raw=r.hex(), Map=m.hex())
        pins.append(pub)
        anchor.append(dict(**pub,Windows={keys[0].decode():ref}))
        start=end
    authority = stock(pins,anchor,offline,out_key)
    def join(j, i, left, right):
        return mpt_join(bits[j],left,right)

    panel = {}
    portable = []
    accepted = []
    for f in (8,16):
        theories = {}
        archives = {}
        for name in ('literal','literal-zero-extra','bottom-1','bottom-2','leaves','coded','hybrid'):
            policy = make_policy(height,f,batch,name)
            publisher = Publisher(policy,[temporal(history,d)[1] for history in old.hist[0]],join)
            phase = defaultdict(Counter)
            phase['birth'].update(publisher.history.stats)
            require(publisher.root == holds[d][1], 'non-native initial map')
            prev=d
            for end in dates[1:]:
                before=publisher.history.stats.copy()
                changes={q:temporal(old.hist[0][q],end)[1] for q in set(mapped[prev:end])}
                require(publisher.publish(changes)==holds[end][1],'coded publisher changed the original root')
                flag='warm' if end==2*d else 'cooldown' if end==5*d else 'measured'
                phase[flag].update(publisher.history.stats-before)
                prev=end
            histories=publisher.history
            theories[name]=dict(stored_nativeword_counts_by_phase=phase,
                                proper_words_measured=phase['measured']['literal_words']+phase['measured']['coded_words'],
                                wire_archive_with_date_index_bytes=encode_history(histories), kinds=policy.kinds,
                                syndrome_widths=policy.widths, native_publish_hashes_with_full_lifecycle=publisher.hashes)
            archives[name]=histories
            del publisher
        outcomes = defaultdict(list)
        for end in chosen_dates:
            epoch=dates.index(end)
            rb, mb, binding=holds[end]
            def primitive(i):
                return temporal(old.hist[0][i],end)[1]
            for pattern in ('aligned','cherries','buried','sparse'):
                sel=selected(height,f,pattern)
                ps=[tuple(p for p in old.posts[i] if p<end) for i in sel]
                values=[temporal(old.hist[0][i],end)[2] for i in sel]
                genuine=b''.join(temporal(old.hist[j][v],end)[1] for j,v in sorted(boundaries(height,sel)))
                leaves={i:mpt_leaf(keys[i],v) for i,v in zip(sel,values,strict=True)}
                per={}
                for name,hist in archives.items():
                    policy=hist.policy
                    plan=policy.calendar(sel)
                    packet, work=hist.prove(epoch,plan,primitive,join)
                    ops, decoded=verify(policy,mb,leaves,packet,join,collect=True)
                    require(len(packet)==len(genuine) and decoded==genuine,'wrong side digest or physical proof extent')
                    nums=[s for s in plan if s.coded]
                    pp,cv=[],[]
                    # Same held-root contract: selection planning is included, output/raw extraction and signatures separate.
                    for _ in range(5):
                        timer=process_time_ns()
                        wire, _ = hist.prove(epoch,policy.calendar(sel),primitive,join)
                        pp.append(process_time_ns()-timer)
                        timer=process_time_ns()
                        verify(policy,mb,leaves,wire,join)
                        cv.append(process_time_ns()-timer)
                    per[name]=dict(proof_words=len(packet)//32,server_fresh_joins=work,client_native_joins=ops['native_joins'],
                                   projected_words=ops['coded_siblings'],erased_in_projected_levels=sum(len(s.erased) for s in nums),
                                   median_prove_us=median(pp)/1000, median_verify_us=median(cv)/1000)
                    if name == 'coded':
                        all_checks = packet
                    if name=='hybrid':
                        if nums:
                            damaged=bytearray(packet)
                            idx=next(i for i,v in enumerate(plan) if v.coded)
                            damaged[32*sum(len(v.hidden) for v in plan[:idx])]^=1
                            try: verify(policy,mb,leaves,bytes(damaged),join)
                            except ValueError: pass
                            else: raise AssertionError('accepted false projected native witness')
                        hybrid=packet
                require(len({v['client_native_joins'] for v in per.values()})==1,'extra client native join')
                # Produce a full record answer under both original signed roots from the projected wire, without
                # the old provider. This path performs a single native bottom-up root check before accepting.
                body, rawwords, cwords = service_packet(note,raw,rows,end,ps,hashes(hybrid),binding)
                sending = unwire(body)
                received = transfer([b'ORmds001',[f,batch,'hybrid'],*sending[1:]])
                query=[end,sel,rb,mb,f,batch,'hybrid']
                terminal=note,len(rows),raw.root()
                _,_,answer,recovered=decode_response(keys,bits,query,received,terminal)
                expected=sha256(cbor.encode(tuple(tuple((p,rows[p]) for p in pp) for pp in ps))).digest()
                require(recovered==genuine and answer==expected,'cold original answers diverged')
                portable.append([query,received]);accepted.append(expected)
                if pattern=='buried':
                    # With an all-coded policy, some unspecified missing nodes are strictly below a
                    # larger missing subtree: the packet still has only one word per actual boundary.
                    sending[3]=all_checks
                    projected=transfer([b'ORmds001',[f,batch,'coded'],*sending[1:]])
                    alt=[end,sel,rb,mb,f,batch,'coded']
                    portable.append([alt,projected]);accepted.append(expected)
                position_set={p for pp in ps for p in pp}
                comparison,_,_=service_packet(note,raw,rows,end,ps,hashes(genuine),binding)
                outcomes[pattern].append(dict(date=end,k=len(sel),raw_outputs=len(position_set),
                    output_bytes=sum(len(rows[p]) for p in position_set),coded_complete_response_bytes=len(received),
                    literal_complete_response_bytes=len(comparison),raw_opening_words=rawwords,
                    raw_consistency_words=cwords, arms=per))
        panel[str(f)]=dict(archive=theories,queries=outcomes)
    from shutil import copyfile
    with TemporaryDirectory() as td:
        temp=Path(td)
        copyfile(raw_key,temp/'input.key');copyfile(out_key,temp/'output.key')
        (temp/'panels').write_bytes(cbor.encode(portable))
        args=[sys.executable,str(Path(__file__).resolve()),'detached',str(height),str(issuer),str(offline)]
        reverified=json.loads(subprocess.check_output(args,cwd=td))
    require(reverified['answers']==sha256(b''.join(accepted)).hexdigest(),'independent stock reply differs')
    output=dict(height=height,batch=batch,dates=chosen_dates,signed_input_size=signed['Size'],
                raw_note_sha256=sha256(note).hexdigest(),output_operator_sha256=sha256(out_key.read_bytes()).hexdigest(),
                approved_wasm=trust.policy.hex(), native_receipt_anchor_checks=authority, signed_output_history=audit_output_prefixes(original),
                additional_stock_differential= reverified, cpu=cpu, fixtures=panel)
    (folder/'aided.json').write_text(json.dumps(output,indent=2)+'\n')
    print('dense and sparse stock differential',reverified,'at',chosen_dates,flush=True)
    for f,profile in panel.items():
        print(f,{n:v['proper_words_measured'] for n,v in profile['archive'].items()},
              {q:(v[0]['arms']['hybrid']['proof_words'],v[0]['arms']['hybrid']['server_fresh_joins'],
                  v[0]['arms']['leaves']['server_fresh_joins']) for q,v in profile['queries'].items()},flush=True)


if __name__=='__main__':
    if sys.argv[1:2]==['detached']:
        print(json.dumps(detached(int(sys.argv[2]),Path(sys.argv[3]),Path(sys.argv[4]))))
        sys.exit()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--height',type=int,default=8)
    p.add_argument('--batch',type=int,default=4)
    p.add_argument('--cpu',type=int,default=74)
    a=p.parse_args()
    check(a.height,a.batch,a.cpu)
