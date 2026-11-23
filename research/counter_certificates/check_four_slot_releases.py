"""Check the per-release absolute radix bound and exhibit linear retiling of a compressed-depth layout after one birth."""

from hashlib import sha256
import json

from balance_radix import Head
from check_four_slot_workloads import OUT
from ct_balance_log import route
from four_slot_archive import reload
from four_slot_publisher import Canonical,Geometry
from named_prefix_patricia import Layout,Archive
from packed_digit_runs import require


def per_release(archive):
    charged=set();totals=[]
    for root in archive.roots:
        todo=[root];cost=0
        while todo:
            v=todo.pop()
            if v==0 or v in charged:continue
            charged.add(v);spec,children=archive.nodes[v];cost+=2
            if spec is not None:
                cost+=spec.arity==4;todo.extend(children)
        totals.append(cost)
    return totals


def comb(power):
    target=1<<power;names={};outsider=None;i=0
    while len(names)<target or outsider is None:
        name=b'emission-'+str(i).encode();i+=1;k=route(name)
        if k>>255:outsider=name
        elif k>>254==0:names.setdefault((k>>(254-power))%target,name)
    initial=[(n,route(n),Head(1,1,sha256(n).digest())) for n in names.values()]
    extra=(outsider,route(outsider),Head(2,1,sha256(outsider).digest()))
    base=Archive(Geometry(Layout(0)));base.append(initial);base.append([extra]);result={}
    for kind in ('binary','radix4','paired'):
        db=Canonical(base,kind);db.store.roots=[db.emit(v) for v in base.roots]
        result[kind]=per_release(reload(db.store.packed()[0]))[-1]
    require(result['binary']==result['radix4']==4 and result['paired']>target//4,'different causal retiling witness')
    return result


def main():
    checked={};strong={}
    for case in ('go0','sabre32','argon32'):
        for axis in ('hash','lex'):
            curves={}
            for mode in ('binary','radix4','paired'):
                prefix=OUT/case/(axis+'-'+mode);stats=json.loads((prefix/'measured.json').read_text())
                work=per_release(reload((prefix/'directory').read_bytes()))
                require(sum(work)==stats['cached_sha_blocks'],'per-release fresh nodes disagree with publisher')
                curves[mode]=work
            gaps=[x-y for x,y in zip(curves['binary'],curves['radix4'],strict=True)]
            require(min(gaps)>=0,'absolute digit costs more than its genuine binary tree')
            checked[case+'-'+axis]=dict(epochs=len(gaps)-1,positive=sum(v>0 for v in gaps),minimum=min(gaps),
                total_saved=sum(gaps),largest_paired_excess_over_binary=max(x-y for x,y in zip(curves['paired'],curves['binary'])),
                blocks=curves)
    for p in (4,6,8):strong[1<<p]=comb(p)
    (OUT/'native-per-release.json').write_text(json.dumps(dict(real=checked,one_new_birth=strong),indent=2)+'\n')
    print('absolute radix checked',sum(v['epochs'] for v in checked.values()),'release/axis pairs;',strong)


if __name__=='__main__':main()
