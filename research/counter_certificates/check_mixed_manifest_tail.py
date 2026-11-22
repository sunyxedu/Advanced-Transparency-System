"""Compare authenticated native group disclosures with raw-suffix candidates on the same held interfaces."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from check_derived_source_cut import pack,unpack
from check_extended_source_queries import questions
from check_mixed_cover_suffix import crossing,installed
from check_mixed_tail_subscription import workload
from check_pascal_source_queries import reject
from check_shared_window_service import wanted
import external_prefix_caps as caps
import mixed_earlier_cover as base
import mixed_manifest_tail as manifests
from packed_digit_runs import require
import shared_window_service as original


def cold(case,root,history,kind,qs,expected,body,mandatory):
    pub,_=installed(case,root,history);v=unpack(body)
    require(type(v) is list and len(v)==4 and v[0]==(b'Xinclude' if mandatory is not None else b'Xlogical') and v[1]==b'issuer','wrong held source or delivery scope')
    cert,sig=v[2];source=original.original_source(kind,pub.s.trust,pub.s.images[kind],pub.s.host,pub.s.notes,caps.encode([cert,caps.decode(sig)]))
    tip=source[1].state if kind=='ordinary' else source[1].cut
    require((tip.size,tip.raw)==expected,'different original terminal raw pin')
    return manifests.read(pub.s,kind,qs,source,v[3],mandatory)


def run(case,end,out,root,history):
    m=base.setup(case,end,root,history);s=m.s;earlier=len(m.frames.cuts)-2;f=m.frames.cuts[earlier].size;band=m.covers.bands[-2].size
    dest=out/(case+str(end));dest.mkdir(exist_ok=True,parents=True);reports={}
    for kind in ('ordinary','grouped'):
        ctx=[s.receipts[kind].read_bytes(),caps.encode(s.signature)];report={}
        cases={'cross':(crossing(s,kind,band),None),'rare':(questions(s,kind,False),None),'popular':(questions(s,kind,True),None),'all':(s.requests[kind],None)}
        for tag,c in [('frame',f),('band',band)]:
            for earlier_history in (False,True):cases[tag+('-cross' if earlier_history else '-tail')]=(workload(s,kind,c,earlier_history),c)
        for name,(qs,c) in cases.items():
            truth=tuple(wanted(s,qs));entry={}
            for mode,mandatory in [('key_only',None)]+([('mandatory',c)] if c is not None else []):
                p=manifests.build(m,kind,qs,earlier,mandatory);tag=b'Xinclude' if mandatory is not None else b'Xlogical';wire=pack([tag,b'issuer',ctx,p]);warm=pack(p)
                answers,rows=manifests.read(s,kind,qs,s.sources[kind],unpack(warm),mandatory);assert answers==truth and rows==(s.raw[mandatory:] if mandatory is not None else ())
                entry[mode]=dict(complete_bytes=len(wire),held_source_bytes=len(warm),queries=len(qs),returned=sum(map(len,truth)),
                                 clear_raw_items=len(p[6]),raw_bytes=sum(map(len,p[6])),separate_group_branch_bytes=len(p[4]),
                                 omitted_group_roots=sum(row[-1] is None for x in p[3] for row in x[3]),wire_sha256=sha256(wire).hexdigest())
                if name in ('cross','frame-cross'):
                    assert cold(case,root,history,kind,qs,(end,s.tree.at(end).root),wire,mandatory)==(answers,rows)
                    bad=deepcopy(p);bad[3][0][3].pop();reject(lambda:manifests.read(s,kind,qs,s.sources[kind],bad,mandatory))
                    if p[6]:
                        bad=deepcopy(p);bad[6][0]+=b'x';reject(lambda:manifests.read(s,kind,qs,s.sources[kind],bad,mandatory))
                if name=='frame-cross' and mandatory is not None:
                    (dest/(kind+'-frame-source-groups.wire')).write_bytes(wire);(dest/(kind+'-frame-source-groups.question')).write_bytes(pack([end,s.tree.at(end).root,c,original.pack_questions(qs)]))
            report[name]=entry
        reports[kind]=report
    return dict(case=case,end=end,original_frame=f,actual_signed_size=s.sources['ordinary'][2],profiles=reports)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--out',type=Path,default=Path('tmp/mixed-source-covers-2026-11-22'));p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--history',type=Path,default=Path('tmp/history-layout-2026-11-22'))
    p.add_argument('--kind',choices=('ordinary','grouped'),default='ordinary');p.add_argument('--read',nargs=2,type=Path);a=p.parse_args()
    if a.read:
        n,h,c,q=unpack(a.read[0].read_bytes());require(n==a.end,'different requested original cutoff');qs=original.read_questions(q)
        answers,raw=cold(a.case,a.root,a.history,a.kind,qs,(n,h),a.read[1].read_bytes(),c)
        result=dict(questions=len(qs),positions=sum(map(len,answers)),mandatory_raw=len(raw),answers_sha256=sha256(caps.encode(answers)).hexdigest())
    else:result=run(a.case,a.end,a.out,a.root,a.history)
    print(json.dumps(result,sort_keys=True))
