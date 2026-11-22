"""Verify genuine independently sealed ordered edits and their authenticated binary compositions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from check_sorted_edit_source import execute,load
from ct_semantic_index import verified_journal
import flat_sorted_source as flat
from monotone_graph import field
from packed_digit_runs import require
from snapshot_hash_archive import Archive
import sorted_edit_edges as edges


def config(a):
    if a.case=='large':
        import check_scaled_go_trace as scaled
        from check_shared_window_genesis import config as raw_config
        trust=raw_config('go')[1]
        raw,tree,labels,_,views,_,_=scaled.build(Path('tmp/go-scaled-direct-2026-11-22'),save=False)
        s=SimpleNamespace(trust=trust,raw=raw,tree=tree,labels=labels,views={'ordinary':[views[i] for i in sorted(views)]},
                          host=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host'))
    else:
        s=load(a.case,a.end)
    archive=Archive()
    material=flat.Material(s,archive)
    return s,material,archive


def keys(a):
    build=a.root/'edge-approved'
    image=bytes.fromhex((build/'sorted_edit_edges.id').read_text().strip())
    b=Path('tmp/flat-sorted-source-2026-11-22/approved/flat_sorted_source.id').read_text().strip()
    step=(a.root/'approved/sorted_edit_source.id').read_text().strip()
    return image,bytes.fromhex(b),bytes.fromhex(step)


def prepare(a):
    s,m,archive=config(a)
    image,base,old_step=keys(a)
    home=a.root/a.case/str(a.end)
    parents=[]
    begin,end=a.first,a.last
    fees=[]
    if a.kind=='leaf':
        data,expected,fees=edges.leaf(image,s,m,archive,begin,end)
    else:
        actual=[]
        for name in a.children:
            d=home/name
            j=json.loads((d/'job.json').read_bytes())
            value=verified_journal(s.host,image.hex(),d/'receipt')
            require(value==edges.statement(image,m,j['first'],j['last']),'wrong certified interval')
            actual.append((value,j))
            parents.append(d/'receipt')
        begin=actual[0][1]['first']
        end=actual[-1][1]['last']
        if a.kind=='join':
            require(len(actual)==2,'binary edit composition needs two adjacent children')
            data,expected=edges.combine(image,m.policy,actual[0][0],actual[1][0])
        else:
            require(len(actual)==1 and end==len(m.frames),'invalid edge endorsement')
            if begin:
                origin=Path('tmp/flat-sorted-source-2026-11-22')/(a.case if m.cuts[begin].size==128 else a.case+str(m.cuts[begin].size))/'receipt'
                prior=verified_journal(s.host,base.hex(),origin)
                require(flat.Anchor.parse(prior).last==m.cuts[begin],'unrelated original starting cut')
                parents.append(origin)
                pre=b'\1'+field(prior)
            else:
                pre=b'\0'
            fixed=b'ETseal01'+image+m.policy+field(actual[0][0])+base+old_step+pre
            if a.kind=='raw':
                from check_mapper_ranges_extended import inventory
                _,_,_,_,_,source,_=inventory(a.case,a.end,Path('tmp/range-source-2026-11-22'))
                parents.append(source)
                journal=verified_journal(s.host,s.trust.raw_image.hex(),source)
                data=fixed+b'\0'+s.trust.raw_image+field(journal)
                expected=b'ETraw001'+base+old_step+image+s.trust.raw_image+m.policy+edges.point(m,end)
            else:
                values=[]
                for kind in ('ordinary','grouped'):
                    p=s.receipts[kind]
                    parents.append(p)
                    values.append((bytes.fromhex(s.images[kind]),verified_journal(s.host,s.images[kind],p)))
                data=fixed+bytes([len(values)])+b''.join(i+field(v) for i,v in values)
                claim=flat.Anchor(m.policy,m.cuts[end],m.catalogue.at(end).root,tuple((i,sha256(v).digest()) for i,v in values))
                expected=b'ETbound1'+base+old_step+image+claim.wire()
    require(expected==edges.statement(image,m,begin,end) if a.kind in ('leaf','join') else True,'different native interval')
    d=home/a.job
    d.mkdir(parents=True,exist_ok=True)
    if (d/'receipt').exists() and data!=(d/'input').read_bytes():
        raise ValueError('existing genuine job with different segment')
    (d/'input').write_bytes(data)
    (d/'expected').write_bytes(expected)
    meta=dict(host=str(s.host),binary=str(a.root/'edge-approved/sorted_edit_edges.bin'),image=image.hex(),
              assumptions=list(map(str,parents)),witness_bytes=fees,bytes=len(data),first=begin,last=end,
              old_size=m.cuts[begin].size,new_size=m.cuts[end].size,kind=a.kind,certified_final_origin=a.kind in ('raw','native'))
    (d/'job.json').write_text(json.dumps(meta,indent=2)+'\n')
    return meta


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('action',choices=('prepare','execute','prove'))
    p.add_argument('case',choices=('go','sabre','large'))
    p.add_argument('end',type=int)
    p.add_argument('job')
    p.add_argument('--kind',choices=('leaf','join','native','raw'),default='leaf')
    p.add_argument('--first',type=int,default=0)
    p.add_argument('--last',type=int)
    p.add_argument('--children',nargs='*',default=[])
    p.add_argument('--threads',type=int,default=6)
    p.add_argument('--root',type=Path,default=Path('tmp/sorted-edit-source-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(prepare(a) if a.action=='prepare' else execute(a),sort_keys=True))
