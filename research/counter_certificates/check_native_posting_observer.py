"""Exercise count and complete-position proofs under original signed Go/CT mapper histories."""

import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from check_posting_observer import monitors
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from checkpoint_service import State
import external_prefix_caps as caps
import native_posting_observer as observer
from packed_digit_runs import require
from posting_observer import Observer, Projected
from public_repair_service import wire, unwire
import shared_issuance_cover as issuance
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
import shared_window_service as source


ROOT = Path('tmp/marginal-posting-observer-2026-11-23')
HOST = Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
OBSERVER = {k:o.minimized() for k,o in monitors().items()}
OBSERVER['second-key-parity']=Projected(Observer(((0,1),(1,0)),(0,1)),(1,))


def requests(request):
    keys, pins, queries = request
    require(type(keys) is list and len(keys)==2 and all(type(k) is bytes for k in keys) and keys[0]!=keys[1],
            'wrong named original keys')
    held = {i:State.decode(v) for i,v in pins}
    require(len(held) == len(pins) and held and all(type(i) is int and i>=0 for i in held),'wrong old pins')
    active = []
    for epoch,lo,hi,kind in queries:
        require(epoch in held and 0<=lo<=hi<=held[epoch].size and kind in OBSERVER,'unlicensed old query')
        active.append((lo,hi,kind))
    return keys,held,active


def read(case, request, packet, replayed=None):
    keys,held,queries = requests(request)
    tag, proof = packet[0],packet[-1]
    if tag == b'POstock1':
        require(len(packet)==5,'invalid original source credential')
        _,credential,link,opening,_ = packet
        store,trust,_,_,_,notes = config(case)
        image = (store.parent/'final-binary_issuances.id').read_text().strip()
        origin = source.original_source('ordinary',trust,image,HOST,notes,caps.encode([credential,link]))
        authorized = issuance.verify(origin,sorted(held),opening)
        require(authorized==held and max(held)==origin[1].index,'different genuine published views')
        authority = 'stock-original-BI-and-external-signature'
    else:
        require(tag==b'POlocal1' and len(packet)==2 and replayed is not None,'missing original bootstrap')
        require(all(replayed.get(i)==v for i,v in held.items()),'different replayed original source')
        authority = 'locally-replayed-original-WASM-and-signature'
    if proof[0]==3:
        ans,work=observer.read_issuance_counts(held,keys,request[2],OBSERVER,proof)
    else:
        ans,work = observer.verify(held[max(held)],keys,queries,OBSERVER,proof)
    return ans,dict(authority=authority,verified_pins=len(held),**work)


def gold(pos, keys, queries):
    masks = defaultdict(int)
    for i,key in enumerate(keys):
        for p in pos.get(key,()):
            masks[p] |= 1 << i
    answers=[]
    for lo,hi,tag in queries:
        m,columns=OBSERVER[tag].resolve(len(keys))
        sequence=(sum(((masks.get(p,0)>>col)&1)<<i for i,col in enumerate(columns)) for p in range(lo,hi))
        answers.append(m.value[m.run(sequence)])
    return answers


def authorize_replay(case, raw_wire, calendar, pins):
    _,trust,_,wasm,driver,go = config(case)
    signal,rows,module = genesis.unpack(raw_wire,calendar[-1])
    require(module is None,'expected independently installed original mapper')
    native = [[i,v.size,v.raw,b'posting-observer-authority',0,0,False,v.mapping] for i,v in pins.items()]
    held, collected = {}, {}
    _, stats = genesis.read_rows(trust,'ordinary',calendar,native,signal,rows,driver,wasm,go,
                                 observed_views=held,retained_records=collected,transport_batch=256)
    return {i:State(*v) for i,v in held.items()},collected['positions'],stats


def run(case,n,folder):
    s = obtain(case,n)
    folder.mkdir(exist_ok=True,parents=True)
    views = s.views['ordinary']
    calendar = [v.size for v in views[1:]]
    epochs = list(range(len(views))) if n<1000 else sorted({0,3,5,len(views)//2,len(views)-1})
    pins = {i:views[i] for i in epochs}
    if n==49152:
        raw_wire = Path('tmp/go-scaled-direct-2026-11-22/installed.wire').read_bytes()
    else:
        signal = signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
        raw_wire,_ = genesis.pack(signal,s.raw)
    started = perf_counter()
    held,positions,stats = authorize_replay(case,raw_wire,calendar,pins)
    require(all(held[i]==v for i,v in pins.items()),'source producer disagrees with real WASM replay')
    counts = Counter({k:len(indices) for k,indices in positions.items()})
    keys = sorted(counts, key=lambda k:(-counts[k],k))[:2]
    summary = dict(replayed_records=n,replay_packet_bytes=len(raw_wire),approved_wasm=s.trust.policy.hex(),
                   external_signed_size=stats['external_signed_size'],replay_seconds=perf_counter()-started,
                   key_counts=[counts[k] for k in keys],keys=[k.decode() for k in keys],workloads={},
                   matched_native_release_count=stats['native_frames'],signed_raw_bytes=stats['source_bytes'])
    (folder/'held').write_bytes(caps.encode([[i,view.encode()] for i,view in held.items()]))
    for scenario,tags in [('marginal',['parity-of-both-counts','second-key-parity']),('ordered',['strict-A-B-A']),
                          ('joint',['same-row','strict-A-B-A','odd-row-with-B'])]:
        queries=[[i,0,pins[i].size,tag] for i in epochs for tag in tags]
        request=[keys,[[i,v.encode()] for i,v in pins.items()],queries]
        _,_,active=requests(request)
        expected=gold(positions,keys,active)
        ask=folder/(scenario+'.request'); ask.write_bytes(caps.encode(request))
        results={}
        arms=['counts','full-positions']
        if scenario=='marginal':arms.append('date-counts')
        if scenario=='ordered':arms.append('strict-subsequence')
        for arm in arms:
            proof=(observer.counts_at_issuances(s.ordinary,keys,pins) if arm=='date-counts' else
                   observer.produce(s.ordinary,keys,active,positions,OBSERVER,arm))
            packet=([b'POlocal1',proof] if n==49152 else
                    [b'POstock1',s.receipts['ordinary'].read_bytes(),s.signature,s.catalogues['ordinary'].prove(epochs),proof])
            encoded=wire(packet);path=folder/(scenario+'-'+arm+'.wire');path.write_bytes(encoded)
            command=[sys.executable,__file__,'read',case,'--ask',str(ask),'--packet',str(path)]
            if n==49152:
                command.extend(['--held',str(folder/'held')])
            checked=json.loads(subprocess.check_output(command))
            require(checked['answers']==expected,'different original signed observation')
            results[arm]=dict(checked,compressed_common_bytes=len(encoded),raw_warm_cbor=len(caps.encode(proof)),
                              compressed_warm_bytes=len(wire(proof)),sha256=sha256(encoded).hexdigest())
        summary['workloads'][scenario]=results
    # Change the externally held map; directory verification must reject it independent of stock source verification.
    state=held[max(epochs)]
    broken=State(state.size,state.raw,bytes([state.mapping[0]^1])+state.mapping[1:])
    try:
        observer.verify(broken,keys,active,OBSERVER,proof)
    except ValueError:
        pass
    else:
        raise AssertionError('accepted another original directory')
    rejected=['modified held native directory']
    if proof[-1]:
        corrupt=[*proof[:-1],proof[-1][:-1]+bytes([proof[-1][-1]^1])]
        try:observer.verify(state,keys,active,OBSERVER,corrupt)
        except ValueError:rejected.append('corrupted native posting fork')
        else:raise AssertionError('accepted a corrupt original posting fork')
    if n==49152:
        partial=unwire((folder/'marginal-counts.wire').read_bytes())[-1]
        try:observer.verify(state,keys,active,OBSERVER,partial)
        except ValueError as why:
            require('ambiguous requested historical observation' in str(why),'unexpected reason for incomplete-evidence failure')
            rejected.append('genuine count proof still ambiguous for actual co-occurrence and clock questions')
        else:raise AssertionError('accepted underdetermined observations under an authentic root')
    if n!=49152:
        changed=list(packet[2]);changed[2]=bytes([changed[2][0]^1])+changed[2][1:]
        faults=[('wrong signed raw link',[packet[0],packet[1],changed,*packet[3:]]),
                ('truncated old issuance proof',[*packet[:3],packet[3][:-1],packet[4]])]
        for description,bad in faults:
            try:read(case,request,bad)
            except (ValueError,subprocess.CalledProcessError):rejected.append(description)
            else:raise AssertionError('accepted '+description)
    summary['rejected']=rejected
    (folder/'verified.json').write_text(json.dumps(summary,indent=2)+'\n')
    return summary


if __name__ == '__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('mode',choices=('run','read'));cli.add_argument('case',choices=('go','sabre'))
    cli.add_argument('--size',type=int);cli.add_argument('--ask',type=Path);cli.add_argument('--packet',type=Path)
    cli.add_argument('--held',type=Path);args=cli.parse_args()
    if args.mode=='run':
        result=run(args.case,args.size,ROOT/(args.case+str(args.size)))
        print(json.dumps({k:{a:v['compressed_warm_bytes'] for a,v in r.items()} for k,r in result['workloads'].items()}))
    else:
        local=None if args.held is None else {i:State.decode(x) for i,x in caps.decode(args.held.read_bytes())}
        ans,stats=read(args.case,caps.decode(args.ask.read_bytes()),unwire(args.packet.read_bytes()),local)
        print(json.dumps(dict(answers=ans,**stats)))
