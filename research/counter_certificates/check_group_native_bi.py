"""Check native MMB group openings at original signed 128 views and source-once 49,152 BI views."""

import argparse
from bisect import bisect_left
from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_scaled_go_trace import build,held_history
from check_shared_window_genesis import config, count_python_sha256, inputs, SETS
from check_shared_window_service import open128
from checkpoint_service import State
import external_prefix_caps as caps
import group_native_bi as group
import nested_postings as hist
from packed_digit_runs import require
from scaled_go_direct_source import CALENDAR
import shared_issuance_cover as issuer
import shared_window_codec as codec
import shared_window_genesis as replay
import shared_window_service as sessions


LARGE=Path('tmp/go-scaled-direct-2026-11-22')
LARGE_SETS=('certified-128-dense','previous-210','mixed-256','tip-single')


def original(case):
    data=open128(case)
    views=dict(enumerate(data.views['ordinary']))
    return data,data.ordinary,views,data.tree,data.raw,tuple(v.size for v in data.views['ordinary'][1:])


def request(case,name):
    if case=='go49152':
        where=LARGE/name
        return sessions.read_questions(codec.decode((where/'request').read_bytes())),caps.decode((where/'golden').read_bytes())
    q,g,_=inputs(case,'ordinary',name)
    return q,g


def oracle(answers,golden):
    require([sha256(caps.encode(v)).digest() for v in answers]==golden,'different original signed-corpus answers')


def counterfeit(p,views,q,calendar):
    k=next((k for k in p.eligible if len(p.groups[k])>=2),None)
    if k is None: return []
    original=p.groups[k]
    p.groups[k]=[hist.Node.branch(*original[:2]),*original[2:]]
    try:
        false,stats=p.emit(set(p.eligible))
    finally:
        p.groups[k]=original
    failures=[]
    for cal in (None,calendar):
        try: group.read(views,q,false,calendar=cal)
        except ValueError as error: failures.append(str(error))
        else: raise AssertionError('accepted two real posting groups merged into a false single original MMB input')
    require('Patricia root' in failures[0] and ('source release' in failures[1] or 'Patricia root' in failures[1]),
            'counterfeit group failed for an unrelated reason')
    return failures


def full_source(output):
    _,trust,_,wasm,reader,go=config('go')
    declared=[State.decode(v) for v in caps.decode((output/'views.cbor').read_bytes())]
    held=held_history()
    require(all(declared[i]==v for i,v in held.items()),'different previously issued BI view')
    q=[[i,v.size,v.raw,b'group-native-audit',v.size,v.size,True,v.mapping] for i,v in enumerate(declared)]
    observed={}
    replay.read(trust,'ordinary',CALENDAR,q,(output/'installed.wire').read_bytes(),reader,wasm,go,
                observed_views=observed,transport_batch=256)
    return {i:State(*v) for i,v in observed.items()}


def prepare(case,out):
    out.mkdir(parents=True,exist_ok=True)
    if case=='go49152':
        rows,tree,_,archive,views,_,_=build(LARGE)
        calendar=CALENDAR;data=None;names=LARGE_SETS
    else:
        data,archive,views,tree,rows,calendar=original(case)
        names=SETS
        (out/'context').write_bytes(caps.encode([data.receipts['ordinary'].read_bytes(),data.signature]))
    whole=list(range(len(views)))
    issued=data.catalogues['ordinary'].prove(whole) if data else None
    ends=[views[i].size for i in whole]
    report={}
    for name in names:
        where=out/name;where.mkdir(exist_ok=True)
        q,gold=request(case,name)
        cover=bisect_left(ends,max((v[1] for v in q),default=0))
        covers={'nearest':cover}
        if cover!=whole[-1]: covers['latest']=whole[-1]
        measurements={}
        for which,i in covers.items():
            start=perf_counter();p=group.Producer(archive,views,tree,rows,q,i)
            packets,stats=p.select()
            stats['selection_seconds']=perf_counter()-start
            stats['wrong_merged_group']=counterfeit(p,views,q,calendar) if which=='nearest' and name in ('dense','previous-210') else []
            if data:
                raw_pins={r[1] for r in q}
                required=sorted({i,whole[-1],*(r[0] for r in q),*(j for j,v in views.items() if v.size in raw_pins)})
                selective=data.catalogues['ordinary'].prove(required)
                stats['selective_issuances']=required
            for mode,wire in packets.items():
                (where/(which+'-'+mode)).write_bytes(wire)
                packet=codec.decode(wire)
                with count_python_sha256() as hashes:
                    ans,work=group.read(views,q,packet,calendar=calendar)
                oracle(ans,gold)
                stats['modes'][mode].update(sha=hashes,verify=work)
                if data:
                    cold=codec.encode([issued,packet])[0]
                    (where/(which+'-'+mode+'-cold')).write_bytes(cold)
                    stats['modes'][mode]['cold_response']=len(cold)+(out/'context').stat().st_size
                    short=codec.encode([selective,packet])[0]
                    (where/(which+'-'+mode+'-selective')).write_bytes(short)
                    stats['modes'][mode]['selective_cold_response']=len(short)+(out/'context').stat().st_size
            measurements[which]=dict(cover=i,cover_size=ends[i],**stats)
        report[name]=dict(queries=len(q),answers=len(gold),cases=measurements)
        (where/'result.json').write_text(json.dumps(report[name],indent=2)+'\n')
    (out/'summary.json').write_text(json.dumps(report,indent=2)+'\n')
    return report


def detached(case,out):
    if case=='go49152':
        views=full_source(LARGE);calendar=CALENDAR;source=None
    else:
        store,trust,calendar,_,_,go=config(case)
        image=(store.parent/'final-binary_issuances.id').read_text().strip()
        host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
        source=sessions.original_source('ordinary',trust,image,host,go,(out/'context').read_bytes())
        views=None
    report=json.loads((out/'summary.json').read_bytes());checked=0
    for name,d in report.items():
        q,gold=request(case,name);where=out/name
        for which,selection in d['cases'].items():
            for mode,metrics in selection['modes'].items():
                warm=(where/(which+'-'+mode)).read_bytes()
                require(len(warm)==metrics['bytes'],'wrong standalone original native proof size')
                if source is not None:
                    wire=(where/(which+'-'+mode+'-cold')).read_bytes()
                    opening,body=codec.decode(wire)
                    views=issuer.verify(source,list(range(source[1].index+1)),opening)
                    require(tuple(views[i].size for i in sorted(views) if i)==tuple(calendar) and body==codec.decode(warm)
                            and len(wire)+(out/'context').stat().st_size==metrics['cold_response'],
                            'different authenticated calendar or source-strict cold native proof')
                    short=(where/(which+'-'+mode+'-selective')).read_bytes()
                    part,body2=codec.decode(short)
                    some=issuer.verify(source,selection['selective_issuances'],part)
                    require(body2==body and len(short)+(out/'context').stat().st_size==metrics['selective_cold_response'],
                            'different selective historical evidence')
                    # With missing unrelated issuance leaf values, native MMB binding alone still authenticates the groups.
                    alt,_=group.read(some,q,body2,calendar=None)
                    oracle(alt,gold)
                else: body=codec.decode(warm)
                result,work=group.read(views,q,body,calendar=calendar)
                require(work==metrics['verify'],'changed original native MMB verification work')
                oracle(result,gold);checked+=1
    (out/'detached.json').write_text(json.dumps(dict(independently_verified=checked))+'\n')
    return checked


if __name__=='__main__':
    cli=argparse.ArgumentParser();cli.add_argument('case',choices=('sabre','go','go49152'));cli.add_argument('out',type=Path)
    cli.add_argument('--detached',action='store_true');a=cli.parse_args();where=a.out/a.case
    if a.detached: print(a.case,detached(a.case,where))
    else:
        d=prepare(a.case,where)
        print(a.case,{k:[v['cases']['nearest']['modes'][c]['bytes'] for c in ('folded','grouped','mixed')] for k,v in d.items()})
