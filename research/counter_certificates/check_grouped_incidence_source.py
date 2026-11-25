"""Restore and query the ordered single-root control in fresh processes from the genuine CARRY issuance."""

from bisect import bisect_left
from collections import defaultdict
from contextlib import closing
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import json
import subprocess
import sys

from carry_gap_restore import state_step
from carry_splice_reader import unpack
from check_carry_splice_source import assets,compress
from check_incidence_source import OUT as REGISTERED
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
from external_prefix_caps import decode,encode
from grouped_incidence_avl import GENESIS
from grouped_incidence_neighbors import epoch
from grouped_incidence_neighbor_query import serve
import grouped_incidence_source as backend
from incidence_source import groups_for
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
import rolling_carry_catalog as roll
from vindex_external_audit import SourceValues


AREA=Path("tmp/grouped-incidence-avl-2026-11-25/registered")


def cold(cfg,held,wire,query=None,*,reject=False):
    with TemporaryDirectory() as t:
        root=Path(t);(root/"old").write_bytes(encode(cfg))
        args=[sys.executable,str(Path(backend.__file__).resolve()),"old",held.hex()]
        if query is not None:
            (root/"request").write_bytes(encode(query));args.append("request")
        r=subprocess.run(args,cwd=t,input=wire,capture_output=True)
    if reject: require(r.returncode!=0,"bad genuinely sourced packet accepted");return
    require(r.returncode==0,r.stderr.decode(errors="replace")[-1100:])
    return decode(r.stdout)


def run(case):
    name,folder,cfg,names,dates,_,_,_,original,_,_=assets(case)
    out=AREA/name;out.mkdir(exist_ok=True,parents=True)
    domain=backend.scope(Trust(*cfg[0]));root=None;pin=GENESIS
    state=backend.genesis();states=[state];entries=[];seals=[roll.state_digest(domain,state)]
    deltas=[];source=[];snaps=[];origin=[];clock=Directory(TreeHash,True)
    for i,t in enumerate(dates,1):
        _,_,cert,_,cols,words,tiles,_,link=unpack((Path("tmp/rolling-carry-catalog-2026-11-25")/name/(str(i)+".delta")).read_bytes())
        m,fresh,sw,_=roll.group_delta(Trust(*cfg[0]).policy,state[0],t,cols,words,tiles)
        pin,root,wire,_=epoch(pin,groups_for(fresh),old=root,stage=i)
        state,entry=state_step(domain,state,t,m,sw,len(fresh),pin.fields())
        require(entry[:3]==original[i-1][:3],"different actual raw or semantic population")
        states.append(state);entries.append(entry);seals.append(roll.state_digest(domain,state))
        deltas.append([t,cols,words,tiles,wire]);source.append([t,cols,words,tiles,None]);origin.append((cert,link))
        clock.append_leaf(TreeHash.leaf(roll.framed_entry(domain,*entry)));snaps.append((pin,root))
    prices=[];first=[];n=len(dates);suites=[]
    for j in range(1,n+1):
        cert,link=origin[j-1]
        for i in range(j):
            packet=[b"IncDelta",states[i],cert,link,deltas[i:j]]
            w=compress(packet)[0]
            actual=cold(cfg,seals[i],w)
            require(actual[:3]==[seals[j],states[j],entries[i:j]],"different registered batch roots")
            prices.append([i,j,len(w)])
        packet=[b"IncBuild",states[0],cert,link,source[:j]]
        w=compress(packet)[0];actual=cold(cfg,seals[0],w)
        require(actual[:3]==[seals[j],states[j],entries[:j]],"different from-genesis source")
        first.append(len(w));signed_size=actual[3]
    terminal=[b"IncDelta",states[0],*origin[-1],deltas]
    (out/"cuts.cold").write_bytes(compress(terminal)[0])
    (out/"build.cold").write_bytes(compress([b"IncBuild",states[0],*origin[-1],source])[0])
    for i,t in enumerate(dates):
        hot=max(sorted(names),key=lambda k:bisect_left(names[k],t))
        for k,lo,hi,last in ((hot,0,t,False),(hot,t//2,t,False),(hot,0,t,True),
                             (b"!!ats-splice-absent!!",0,t,False),(hot,t//2,t//2,False)):
            suites.append(("epoch"+str(i+1),[i+1,t,entries[i][1],k,lo,hi,last]))
    if case=="sabre":
        cross=Path("tmp/carry-cut-splice-2026-11-25/sabre464/crossover")
        suites.extend((p.parent.name,decode(p.read_bytes())) for p in sorted(cross.glob("*/query")))
    hist=[];enroll=[];sample=None
    with closing(SourceValues(folder,existing=True)) as raw:
        for label,q in suites:
            e,t,raw_hash,k,lo,hi,last=q
            h,tree=snaps[e-1]
            proof,ps,_=serve(h,tree,names,t,k,lo,hi,latest=last)
            actual=names.get(k,[]);want=actual[bisect_left(actual,lo):bisect_left(actual,hi)]
            if last:want=want[-1:]
            require(ps==want,"different original requested records")
            bodies=[raw.rows(p) for p in ps];gold=[[p,b] for p,b in zip(ps,bodies,strict=True)]
            for strict in (False,True):
                sides=raw_sides(SimpleNamespace(n=t,root=raw_hash,subroot=raw.subroot),
                                ps,dict(zip(ps,bodies,strict=True))) if strict and ps else b""
                ask=[*q,strict]
                packet=[state,entries[e-1],list(inclusion_path(clock.at(n),e-1)),proof,bodies,sides]
                w=compress(packet)[0]
                require(cold(cfg,seals[-1],w,ask)==gold,"signed historical payload differs")
                if sample is None and ps and strict: sample=packet,ask
                hist.append(dict(label=label,raw=strict,bytes=len(w),hits=len(ps)))
                path=REGISTERED/name/"fixed"/(label+("-raw" if strict else "")+".cold")
                if path.exists():
                    reference=path.read_bytes()
                    frequent=REGISTERED/name/"frequency"/path.name
                    require(frequent.read_bytes()==reference,"query-independent enrolled construction changed first-read data")
                    r=cold(cfg,seals[0],reference,ask)
                    require(r[:3]==[seals[e],states[e],entries[:e]] and r[-1]==gold,
                            "same real first-contact packet produced different native results")
                    enroll.append(dict(label=label,raw=strict,bytes=len(reference),sha256=sha256(reference).hexdigest()))
    bad,ask=sample
    tamper=deepcopy(bad);tamper[4][0]+=b"!"
    cold(cfg,seals[-1],compress(tamper)[0],ask,reject=True)
    tamper=deepcopy(bad);tamper[5]=tamper[5][:-32]
    cold(cfg,seals[-1],compress(tamper)[0],ask,reject=True)
    tamper=deepcopy(terminal);tamper[2]=tamper[2][:-1]
    cold(cfg,seals[0],compress(tamper)[0],reject=True)
    tamper=deepcopy(terminal);tamper[4][-1][-1]=b"x"
    cold(cfg,seals[0],compress(tamper)[0],reject=True)
    report=dict(case=name,pinned_raw_signed_size=signed_size,
                original_raw_image=Trust(*cfg[0]).raw_image.hex(),genuine_parent_sha=sha256(origin[-1][0]).hexdigest(),
                all_interval_updates=prices,genesis_source=first,held_history=hist,
                byte_identical_existing_bank_first_packets=enroll,strict_and_native_windows=len(hist),
                refused=["original source","native old map","returned record","RFC inclusion"],
                final_token=seals[-1].hex())
    (out/"report.json").write_text(json.dumps(report,indent=2)+"\n")
    print(name,len(prices),len(hist),len(enroll),prices[-n],first[-1],flush=True)


if __name__=="__main__":
    for case in sys.argv[1:]:run(case)
