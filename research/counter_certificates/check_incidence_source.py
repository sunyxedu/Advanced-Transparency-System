"""Test first enrollment, missed issues and actual historical queries against genuine CARRY receipts in fresh processes."""

import argparse
from bisect import bisect_left
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from bench_incidence_directory import OUT as ARCHIVE,source_batches
from carry_gap_restore import state_step
from carry_splice_reader import unpack
from check_carry_splice_source import assets,compress
from check_catalog_splice_source import collect
from check_matched_vindex_pages import save_report
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
from external_prefix_caps import encode,decode
from incidence_query import serve
import incidence_source as model
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import best
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
import rolling_carry_catalog as roll
from vindex_cold_public import decode_increasing


OUT = Path('tmp/registered-incidence-2026-11-25')


def detached(cfg,held,mode,wire,request=None):
    with TemporaryDirectory() as tmp:
        f = Path(tmp)/'trust'
        f.write_bytes(encode(cfg))
        cmd = [sys.executable,Path(model.__file__).resolve(),f,held.hex(),mode]
        if request is not None:
            q = Path(tmp)/'request'
            q.write_bytes(encode(request))
            cmd.append(q)
        proc = subprocess.run(cmd,input=wire,cwd=tmp,capture_output=True)
    if proc.returncode:
        raise ValueError(proc.stderr.decode()[-1000:])
    return decode(proc.stdout)


def expect_rejection(cfg,held,mode,packet,request=None):
    try:
        detached(cfg,held,mode,compress(packet)[0],request)
    except ValueError:
        return
    raise ValueError('detached receiver accepted an unrelated original transaction')


def trim_frames(frames,indices):
    selected = set(indices)
    result = []
    for t,cols,words,tiles in frames:
        mapped = sorted({p for _,tape in cols for p in decode_increasing(tape)})
        require(len(mapped)*32 == len(words),'different approved frame column')
        paid = b''.join(words[i*32:(i+1)*32] for i,p in enumerate(mapped) if p not in selected)
        result.append([t,cols,paid,tiles])
    return result


def issued_query(mode,owner,snap,t,k,lo,hi,last):
    if mode.startswith('adaptive-'):
        from adaptive_incidence import serve as mixed_serve
        choices,ps = mixed_serve(owner,snap,t,k,lo,hi,latest=last)
        return min((wire for _,wire in choices),key=len),ps
    return serve(owner,snap,t,k,lo,hi,latest=last)


def check(case,mode):
    name,folder,cfg,names,dates,*_ = assets(case)
    trust = Trust(*cfg[0])
    scope = model.scope(trust,mode)
    rows,tree,clock,labels,approved,_,_ = collect(name)
    require(clock == dates,'different original calendar')
    grouped = source_batches(rows,approved,dates)
    original = Path('tmp/rolling-carry-catalog-2026-11-25')/name
    cuts = decode((ARCHIVE/name/(mode+'.proofs')).read_bytes())
    pins = decode((ARCHIVE/name/(mode+'.pins')).read_bytes())
    frames,links,receipts = [],[],[]
    states = [model.genesis(mode)]
    owner = model.publisher(mode)
    snaps,entries,report = [],[],{}
    history = Directory(TreeHash,True)
    for i,t in enumerate(dates):
        tag,_,receipt,end,cols,words,tiles,_,link = unpack((original/f'{i+1}.delta').read_bytes())
        require(tag == b'CATdelta1' and end == t,'different retained issuance')
        snap,wire,_ = owner.append(grouped[i])
        require(snap.pin.fields() == pins[i] and wire == cuts[i],'independent source mapper differs from native archive')
        m,fresh,raw,_ = roll.group_delta(trust.policy,states[-1][0],t,cols,words,tiles)
        require(model.groups_for(fresh) == grouped[i],'unapproved raw mapping or position')
        state,entry = state_step(scope,states[-1],t,m,raw,len(fresh),snap.pin.fields())
        require(entry[1] == tree.at(t).root,'different original historical raw root')
        history.append_leaf(TreeHash.leaf(roll.framed_entry(scope,*entry)))
        states.append(state);entries.append(entry);snaps.append(snap)
        frames.append([t,cols,words,tiles]);links.append(link);receipts.append(receipt)
    seals = [roll.state_digest(scope,s) for s in states]
    folder = OUT/name/mode
    folder.mkdir(parents=True,exist_ok=True)
    deltas = []
    for j in range(1,len(frames)+1):
        for i in range(j):
            for variant in (['cuts','build'] if i == 0 else ['cuts']):
                unit = [b'IncDelta' if variant == 'cuts' else b'IncBuild',states[i],receipts[j-1],links[j-1],
                        [[*frames[z],cuts[z] if variant == 'cuts' else None] for z in range(i,j)]]
                wire,_ = compress(unit)
                actual = detached(cfg,seals[i],mode,wire)
                require(actual[:3] == [seals[j],states[j],entries[i:j]],'wrong independently enrolled historical state')
                deltas.append(dict(before=i,after=j,policy=variant,bytes=len(wire),stock_signed_size=actual[3]))
                if i == 0 and j == len(frames):
                    (folder/(variant+'.cold')).write_bytes(wire)
    previous = len(frames)-1
    base = [b'IncDelta',states[previous],receipts[-1],links[-1],[[*frames[-1],cuts[-1]]]]
    for label in ('held','receipt','literal','mapped','index','external'):
        packet,new_held = deepcopy(base),seals[previous]
        if label == 'held':
            new_held = bytes(32)
        elif label == 'receipt':
            packet[2] = packet[2][:-32]+bytes(32)
        elif label == 'literal':
            packet[4][0][1][0][0] = b'!!substituted!!'
        elif label == 'mapped':
            packet[4][0][2] = bytes([packet[4][0][2][0]^1])+packet[4][0][2][1:]
        elif label == 'index':
            packet[4][0][4] = packet[4][0][4][:-8]
        else:
            packet[3][3][0] = bytes(32)
        expect_rejection(cfg,new_held,mode,packet)
    asks = []
    post = {key:sorted(ps) for key,ps in names.items()}
    for i,t in enumerate(dates):
        hot = max(sorted(post),key=lambda k:bisect_left(post[k],t))
        for k,lo,hi,last in ((hot,0,t,False),(hot,t//2,t,False),(hot,0,t,True),
                             (b'!!ats-splice-absent!!',0,t,False),(hot,t//2,t//2,False)):
            asks.append((f'epoch{i+1}',[i+1,t,tree.at(t).root,k,lo,hi,last]))
    controls = Path('tmp/carry-cut-splice-2026-11-25/sabre464/crossover')
    if case == 'sabre':
        asks += [(p.parent.name,decode(p.read_bytes())) for p in sorted(controls.glob('*/query'))]
    prices,first = [],[]
    rcost = {}
    for label,q in asks:
        e,t,rawroot,k,lo,hi,last = q
        ps = post.get(k,[])
        hits = ps[bisect_left(ps,lo):bisect_left(ps,hi)]
        if last:
            hits = hits[-1:]
        bodies = [rows[p] for p in hits]
        gold = [[p,b] for p,b in zip(hits,bodies,strict=True)]
        sides = raw_sides(SimpleNamespace(n=t,root=rawroot,subroot=tree.at(t).subroot),hits,dict(zip(hits,bodies))) if hits else b''
        proof,got = issued_query(mode,owner,snaps[e-1],t,k,lo,hi,last)
        require(got == hits,'directory changed the original raw evidence')
        for strict in (False,True):
            packet = [states[-1],entries[e-1],list(inclusion_path(history.at(len(dates)),e-1)),proof,bodies,sides if strict else b'']
            wire,_ = compress(packet)
            req = [*q,strict]
            require(detached(cfg,seals[-1],mode,wire,req) == gold,'incorrect detached historical raw answer')
            prices.append(dict(label=label,epoch=e,strict_raw=strict,rows=len(hits),bytes=len(wire)))
        if not label.startswith('epoch'):
            previous = json.loads((controls/label/'verified.json').read_bytes())
            require(previous['answer_rows'] == len(gold),'different independent cold query')
            for strict in (False,True):
                req = [*q,strict]
                packet = [b'IncFirst',receipts[e-1],links[e-1],trim_frames(frames[:e],hits),bodies,sides if strict else b'']
                if e not in rcost:
                    rcost[e] = best_transport(receipts[e-1])[0]
                wire,codec = best(packet,rcost[e])
                actual = detached(cfg,seals[0],mode,wire,req)
                require(actual[:3] == [seals[e],states[e],entries[:e]] and actual[-1] == gold and
                        sha256(encode([actual[3],gold])).hexdigest() == previous['answer_sha256'],
                        'first contact changed the original answer or complete verified history')
                (folder/(label+('-raw' if strict else '')+'.cold')).write_bytes(wire)
                first.append(dict(label=label,strict_raw=strict,bytes=len(wire),codec=codec,original_replay=previous['raw_replay_bytes'],
                                  original_carry=previous['bare_carry_bytes'],certified_bplus=previous['bplus_bytes'],
                                  terminal_cut=previous['cut']['bytes'],actual_rows=len(gold)))
    if asks:
        # The last query is not required to have a hit; use the first genuine positive.
        label,q = next((v,q) for v,q in asks if not q[-1] and q[3] in post and q[1]>0)
        e,t,pin,k,lo,hi,last = q
        proof,ps = issued_query(mode,owner,snaps[e-1],t,k,lo,hi,last)
        packet = [states[-1],entries[e-1],list(inclusion_path(history.at(len(dates)),e-1)),proof,[rows[p] for p in ps],b'']
        bad = deepcopy(packet);bad[1][3][-1] = bytes(32)
        expect_rejection(cfg,seals[-1],mode,bad,[*q,False])
        bad = deepcopy(packet);bad[4][0] += b'X'
        expect_rejection(cfg,seals[-1],mode,bad,[*q,False])
    report.update(case=name,mode=mode,held_digest_bytes=32,final=seals[-1].hex(),genuine_carry=sha256(receipts[-1]).hexdigest(),
                  actual_dates=dates,endpoint_journals=deltas,historical=prices,first=first,tampering_rejected=8)
    save_report(folder/'report.json',report)
    print(name,mode,len(deltas),len(prices),[(r['label'],r['bytes']) for r in first if not r['strict_raw']],flush=True)


if __name__ == '__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case',choices=['go','sabre'])
    cli.add_argument('--mode',choices=['fixed','frequency','adaptive-1','adaptive-4'],default='frequency')
    a=cli.parse_args()
    check(a.case,a.mode)
