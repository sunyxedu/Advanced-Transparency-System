"""Isolate the early training decision, later verified rebuild and final key queries on two real sources."""

import argparse
from bisect import bisect_right
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_certified_mixed_name_source import earlier,public,names_at,go_link
from check_extended_source_queries import questions
from check_shared_window_service import wanted
from ct_balance_log import route
from detached_graph_read import Trust
import external_prefix_caps as caps
from feature_patricia_archive import Disk
import feature_directory_source as source
from multihead_repair_receiver import best_transport,transport
import named_patricia_source as native
from original_extension_indexes import build_case
import shared_manifest_source as carry


def isolated(role,args,assets):
    with TemporaryDirectory() as tmp:
        area=Path(tmp)
        for name,data in args.items():(area/name).write_bytes(data)
        for name,file in assets.items():(area/name).symlink_to(file.resolve())
        got=subprocess.run([sys.executable,Path(__file__).resolve(),'child',role],cwd=area,capture_output=True)
        if got.returncode:raise ValueError(got.stderr.decode()[-950:])
        return caps.decode(got.stdout)


def child(role):
    def get(n):return Path(n).read_bytes()
    if role=='query':
        ans=source.read(get('license'),get('pin'),caps.decode(get('questions')),transport(get('wire')))
        return sha256(caps.encode(ans)).digest()
    trust=Trust(*caps.decode(get('trust')))
    if role=='train':
        return source.begin(trust,Path('host').resolve(),Path('note').resolve(),*caps.decode(get('config')),
                            caps.encode(transport(get('wire'))))
    _,license,work=source.attach(trust,Path('host').resolve(),Path('note').resolve(),get('pin'),get('early'),get('cache'),
                                 caps.encode(transport(get('wire'))))
    return license,work


def run(case,size,area):
    from cochange_checkpoint import HOST
    trust,frames,facts,sig,receipt=earlier(case,size)
    graph,_,_,_,notes=public(case)
    links={'host':HOST,'note':notes}
    original={'trust':(graph/'trust').read_bytes()}
    B=8192
    prior=[b'MXprior1',receipt.read_bytes(),sig,carry.encode(frames),facts]
    old_wire=best_transport(prior)[0]
    config=caps.encode([B,len(frames),size])
    early,cache=isolated('train',dict(original,wire=old_wire,config=config),links)
    # Load later input only after the isolated first-stage decision has returned.
    end=144 if case=='go' else 464
    s=build_case(case,end)
    allframes=carry.from_binary_job(s.trust,s.ordinary.job()[0])
    allnames=names_at(allframes,s.labels)
    assert list(allframes[:len(frames)])==list(frames) and allnames[:len(facts)]==facts
    late_file=Path('tmp/large-original-source-2026-11-22')/case/str(end)/'published'/str(len(allframes))/'source.receipt'
    protected=caps.decode(caps.decode(early)[1])
    oldinfo=protected[11:13]
    op=[] if oldinfo==list(s.sources['ordinary'][2:]) else go_link(
        Path('tmp/causal-cochange-origin-2026-11-23/go20'),'operator-extension',s.signature[0],*oldinfo,False)
    later=[b'MXlater1',late_file.read_bytes(),s.signature,carry.encode(allframes[len(frames):]),allnames[len(facts):],op]
    late_wire=best_transport(later)[0]
    pin=sha256(early).digest()
    cfg=dict(original,wire=late_wire,pin=pin,early=early,cache=cache)
    license,work=isolated('attach',cfg,links)
    arc,same,_=source.attach(trust,s.host,notes,pin,early,cache,caps.encode(later))
    assert same==license
    area.mkdir(parents=True,exist_ok=True)
    path=area/'directory'
    with path.open('wb') as f:arc.packed(f)
    q=[*questions(s,'ordinary',False),*questions(s,'ordinary',True)]
    with path.open('rb') as f:
        disk=Disk(f,B)
        responses=[]
        for e,n,h,k,lo,hi,latest,_ in q:
            clocks,versions=s.ordinary.versions.get(route(k),((),()))
            raw_size=s.views['ordinary'][e].size
            idx=bisect_right(clocks,raw_size)-1
            part=versions[idx] if idx>=0 else None
            responses.append(native.response(disk,e,(k,n,h,lo,hi,latest),part,s.tree.at(raw_size),s.raw))
    wire=best_transport(responses)[0]
    query_cfg=dict(license=license,pin=sha256(license).digest(),questions=caps.encode(q),wire=wire)
    assert isolated('query',query_cfg,{})==sha256(caps.encode(wanted(s,q))).digest()
    bad=deepcopy(q);bad[-1]=[*bad[-1][:-1],bytes(32)]
    corrupt=caps.decode(early);corrupt[2]=corrupt[2]+b'x'
    rejected=[]
    for role,name,p,files in [('query','incorrect old original root',dict(query_cfg,questions=caps.encode(bad)),{}),
        ('attach','different already held test policy',dict(cfg,early=caps.encode(corrupt)),links),
        ('train','later receipt at the early cutoff',dict(original,wire=best_transport([*prior[:1],late_file.read_bytes(),*prior[2:]])[0],config=config),links)]:
        try:isolated(role,p,files)
        except ValueError:rejected.append(name)
        else:raise AssertionError(name)
    (area/'verified.json').write_text(json.dumps(dict(case=case,old=size,new=end,queries=len(q),work=work,
           initial= len(old_wire),early_retained=len(cache)+len(early),attachment=len(late_wire),
           license=len(license),archive=path.stat().st_size,query_response=len(wire),rejections=rejected),indent=2)+'\n')
    print(case,size,end,len(wire),work['branch_words'],len(license),flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('cmd');p.add_argument('case')
    p.add_argument('n',nargs='?',type=int);p.add_argument('area',nargs='?',type=Path)
    a=p.parse_args()
    if a.cmd=='child':sys.stdout.buffer.write(caps.encode(child(a.case)))
    else:run(a.case,a.n,a.area)
