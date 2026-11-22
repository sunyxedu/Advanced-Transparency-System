"""Check composite-key extrema against both real source issuers and the official NMT node hash implementation."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from check_deployed_nmt import build,convert,named_cases
from check_derived_source_cut import pack as encode,unpack
from check_pascal_source_queries import reject
from check_shared_window_service import wanted
from check_source_extension import pinned
import external_prefix_caps as caps
import namespace_interval_control as intervals
from pascal_source_native import material
import snapshot_hash_archive as index
import snapshot_window_service as windows


def run(case,end,root,old,out):
    tool=build(out,False);s,m,layout,_,old_image,_,_,_=material(case,end,root,old)
    archive=index.Archive()
    for cut,rows in zip(m.cuts[1:],m.records,strict=True):archive.publish(cut.size,rows)
    rows=[k.to_bytes(32,'big')+pack('>Q',p)+v for k,p,v in layout.rows];tr=intervals.tree(rows);keys,cases=named_cases(s,m,rows)
    groups=defaultdict(list)
    for k,p,_ in layout.rows:groups[k.to_bytes(32,'big')].append(p)
    # Add typical transaction-window batches that are genuinely held at old (including unissued raw) cuts.
    from check_shared_window_service import workloads
    for name in ('one','sparse-32','sparse-256'):
        ids,_=workloads(s,case)[name];cases[name]=[s.requests['ordinary'][i] for i in ids]
    profiles={}
    for kind in ('ordinary','grouped'):
        ctx=unpack((out/(case+str(end))/(kind+'.root')).read_bytes())
        approved,official,opened=convert(kind,s,tool,old_image,ctx,wide=True)
        assert official==tr[0] and opened==rows
        priced={}
        for name,q in cases.items():
            qs=(q if kind=='ordinary' else [[*v[:-1],s.views[kind][v[0]].root] for v in q]);truth=tuple(wanted(s,qs))
            packet=intervals.prepare(s,m,kind,qs,tr,groups);wire=encode(packet)
            assert intervals.read(tool,approved,official,qs,unpack(wire))==truth
            baseline,_=windows.build(s,m,archive,kind,qs,mode='latest');control=encode(baseline)
            assert tuple(windows.read(approved,qs,unpack(control)))==truth
            tags=packet[-2];priced[name]=dict(questions=len(qs),returned=sum(map(len,truth)),hidden_nodes=sum(isinstance(t,list) and t[0]!=3 for t in tags),
                clear_leaf_occurrences=sum(isinstance(t,list) and t[0]==3 for t in tags),external_route_bounds=len(packet[3]),
                unique_raw_bytes=sum(map(len,packet[-1])),held_root_wire=len(wire),original_bplus_wire=len(control),
                historical_source_already_converted=len(encode(ctx)),cold_explicit_plus_query=len(encode([ctx,packet])))
            if name=='rare':
                dest=out/(case+str(end));(dest/(kind+'.wide.query')).write_bytes(wire)
                bad=packet.copy();bad[-2]=[];bad[-1]=[];reject(lambda:intervals.read(tool,approved,official,qs,bad))
                bad=packet.copy();bad[-1]=[b'wrong original'];reject(lambda:intervals.read(tool,approved,official,qs,bad))
        profiles[kind]=priced
    return dict(case=case,source_size=end,postings=len(rows),routes=len(keys),root_bytes=len(tr[0]),
                official_hash_tree_root=tr[0].hex(),original_flat_program=old_image,original_signed_size=s.sources['ordinary'][2],
                rejected_opaque_substitution=True,mode='composite route32+position8 namespace, protocol-specific window classifier',profiles=profiles)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('go','sabre'));p.add_argument('end',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--original',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'))
    p.add_argument('--out',type=Path,default=Path('tmp/deployed-nmt-2026-11-22'));p.add_argument('--read',choices=('ordinary','grouped'));a=p.parse_args()
    if a.read:
        kind=a.read;trust,_,host,notes=pinned(a.case,a.root);directory=a.out/(a.case+str(a.end))
        img=(a.root/'horizon-projection-2026-11-21'/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')).read_text().strip()
        old_img=(a.original/'approved/flat_sorted_source.id').read_text().strip();tool=build(a.out,False)
        trusted=SimpleNamespace(trust=trust,host=host,notes=notes,images={kind:img});approved,origin,_=convert(kind,trusted,tool,old_img,unpack((directory/(kind+'.root')).read_bytes()),wide=True)
        assert approved.anchor.last.size==a.end
        qs=caps.decode((directory/(kind+'.questions')).read_bytes());ans=intervals.read(tool,approved,origin,qs,unpack((directory/(kind+'.wide.query')).read_bytes()))
        result=dict(root=origin.hex(),signed_size=approved.native[2],questions=len(qs),returned=sum(map(len,ans)),answers_sha256=sha256(caps.encode(ans)).hexdigest())
    else:result=run(a.case,a.end,a.root,a.original,a.out)
    print(json.dumps(result,sort_keys=True))
