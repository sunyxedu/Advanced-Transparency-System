"""Cross-check depth feasibility, logarithmic recoding, dynamic edits and native proof work at original log sizes."""

import argparse,json,re,subprocess
from hashlib import sha256
from pathlib import Path
from random import Random

from age_core_recode import SharedCores,geometry,transfer,recode
from capped_age_catalogue import CappedCatalogue,capped_geometry
from check_flat_sorted_source import env
from check_sorted_edit_edges import config
from check_sorted_edit_source import reject
from measure_run_source_controls import COST
from omega_age_catalogue import omega_length
from validity_history import Nodes,History,Gap,verify_points


def mass(n,a,b):
    tip=(n-1).bit_length()+b;total=0;i=0
    while i<n:
        p=max(1,(i+2)//3);end=min(n,3*((1<<p.bit_length())-1)+1)
        total+=(end-i)<<(tip-min(tip,omega_length(p)+a));i=end
    return total,1<<tip


def check_shape(n,shape,a,b,*,size=None):
    indices=range(n) if size is None else [v.start for v in shape.logical]
    worst=0
    for i in indices:
        p=shape[i] if size else i
        begin=0;end=n;depth=0
        while end-begin>1:
            m=shape.split(begin,end);assert begin<m<end
            if p<m:end=m
            else:begin=m
            depth+=1
        assert depth<=min(omega_length(max(1,(i+2)//3))+a,(n-1).bit_length()+b)
        worst=max(worst,depth)
    return worst


def small():
    rng=Random(701);items=[];live=CappedCatalogue();cuts=0
    for t in range(65):
        extra=[rng.randbytes(32) for _ in range(rng.randrange(1,17))]
        changes={rng.randrange(len(items)):rng.randbytes(32) for _ in range(5)} if items else {}
        for i,h in changes.items():items[i]=h
        items.extend(extra);x=live.publish(t,extra,changes.items())
        assert x.digest==Nodes(items,capped_geometry(len(items))).root
        check_shape(len(items),capped_geometry(len(items)),3,1);cuts+=1
    checked=0
    for n in [*range(1,335),496,512,1294,30611,1<<24,3*((1<<32)-1)+1]:
        for a,b in ((3,1),(2,3)):
            g=geometry(n,a,b);base=geometry(n,a,b,False)
            assert mass(n,a,b)[0]<=mass(n,a,b)[1] and g.round_after<=n
            for s in (g,base):check_shape(n,s,a,b,size=True)
            if n<335:
                rows=[(i,i,sha256(i.to_bytes(2,'big')).digest()) for i in range(n//3)]
                dates=History(rows,uniform=True);tree=SharedCores(dates,a,b)
                ids=sorted(rng.sample(range(len(tree.objects)),min(8,len(tree.objects))))
                ranks=sorted(tree.rank[i] for i in ids)
                values={tree.rank[i]:tree.objects[i].digest() for i in ids}
                proof=tree.tree.proof(ranks)
                verify_points(len(tree.objects),tree.layout,values,proof,tree.root)
                cells=bytearray(b''.join(tree.cells));cells[0]^=1
                reject(lambda:recode(len(tree.objects),dates.root,a,b,bytes(cells)))
            checked+=1
    first=next(n for n in range(1,800,3) if (lambda v:v[0]>v[1])(mass(n,2,2)))
    assert (first,mass(first,2,2))==(496,(2050,2048))
    return dict(native_shapes=checked,live_calendars=cuts,first_failing_all_distinct=(first,2050,2048))


def large(a):
    s,m,old=config(a)
    dated=History([(k,p,old.raw_hashes[p]) for k,p in sorted(old.terms)],uniform=True)
    live=CappedCatalogue();live.publish(0,[Gap(None,None,0,0).digest()])
    cur=0;stats=[]
    for cut in m.cuts[1:]:
        base=live.head.count;patch={};fresh=[]
        while cur<len(dated.edits) and dated.edits[cur][0]<cut.size:
            p,closed,added=dated.edits[cur];cur+=1
            for i,h in closed:
                if i<base:patch[i]=h
                else:fresh[i-base]=h
            fresh.extend(added)
        live.publish(cut.size,fresh,patch.items())
        stats.append(dict(end=cut.size,**live.work))
    n=len(dated.objects);assert live.head.digest==Nodes([v.digest() for v in dated.objects],capped_geometry(n)).root
    report={}
    original=a.root/'matched-large/uniform.journal'
    image=(a.root/'approved/age_validity_source.id').read_text().strip()
    for rounded in (False,True):
        folder=a.root/('compact-approved' if rounded else 'core-approved')
        for pair in [(3,1),(2,3)]:
            table=SharedCores(dated,*pair,rounded=rounded)
            name=('rounded-' if rounded else 'exact-')+str(pair[0])+str(pair[1])
            home=a.root/'large-recoding'/name;home.mkdir(parents=True,exist_ok=True)
            wire,out=transfer(bytes.fromhex(image),original.read_bytes(),table,pair,rounded=rounded)
            (home/'input').write_bytes(wire)
            with (home/'log').open('w') as log:
                subprocess.run([COST,folder/'core_validity.bin',home/'input',home/'journal',image,original],
                               env=env(Path('tmp'),8),stdout=log,stderr=log,check=True)
            assert (home/'journal').read_bytes()==out
            fee=re.search(r'user_cycles=(\d+) segments=(\d+)',(home/'log').read_text());assert fee
            report[name]=dict(user_cycles=int(fee[1]),segments=int(fee[2]),source_cells=len(table.cells),
              total_input=len(wire),worst=check_shape(n,table.layout,*pair,size=True),root=table.root.hex(),
              exact_prefix_end=table.layout.round_after)
    output=dict(conditional_execution_only=True,size=a.end,occurrences=len(dated.rows),count=n,variants=report,online=stats)
    (a.root/'large-recoding/summary.json').write_text(json.dumps(output,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=('test','large'));p.add_argument('end',type=int,nargs='?')
    p.add_argument('--root',type=Path,default=Path('tmp/age-validity-2026-11-22'));a=p.parse_args()
    print(json.dumps(small() if a.case=='test' else large(a)))
