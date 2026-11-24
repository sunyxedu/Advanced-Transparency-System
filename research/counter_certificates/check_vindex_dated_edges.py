"""Small independent native-root, membership, absence and corrupted-sibling checks for the dated disk layouts."""

from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from check_vindex_dated_storage import MODES,reader
from check_vindex_map_cut_edges import Tree
from packed_digit_runs import require
import vindex_calendar_lca as calendar
from vindex_dated_plan import NativePlan
from vindex_dated_storage import write_common,write_map
from vindex_external_audit import EMPTY,ExternalAudit,verify_lookup
from vindex_history import leaf
from ct_cold_disclosure import TreeHash


def run(events,epochs):
    with TemporaryDirectory() as temp:
        area=Path(temp)
        src=area/'source'
        previous=ExternalAudit(src)
        previous.build(((k,t,p) for k,rows in sorted(events.items()) for t,p in rows),epochs)
        previous.close()
        plan=NativePlan(src)
        write_common(plan,area/'common')
        write_common(plan,area/'calendar-common',calendar=True)
        native=[]
        for e in range(epochs+1):
            values={}
            for k,changes in events.items():
                peaks=[]
                for i,(t,p) in enumerate(changes):
                    if t>e:
                        break
                    x=leaf(p)
                    n=i
                    while n&1:
                        x=TreeHash.join(peaks.pop(),x)
                        n>>=1
                    peaks.append(x)
                if peaks:
                    value=peaks[-1]
                    for x in reversed(peaks[:-1]):
                        value=TreeHash.join(x,value)
                    values[k]=value
            native.append((Tree(values),values))
        keys=set(events)|{b'!',b'A',b'ABC',b'x'*1024,b'~missing'}
        for mode,keep in product(MODES,(False,True)):
            name=mode+('' if keep else '-derived')
            if mode=='calendar':
                calendar.write(plan,area/name,leaf_hashes=keep)
            else:
                write_map(plan,area/name,mode,leaf_hashes=keep)
            a=reader(area,src,mode,leaf_hashes=keep)
            for e,(tree,values) in enumerate(native):
                root=tree.hash(tree.root)
                require(a.root(e)==root,'different exact historical root')
                for k in keys:
                    val,proof,_=a.lookup(e,k)
                    require(val==values.get(k) and proof==tree.point(k),'different ordinary native point proof')
                    verify_lookup(root,k,val,proof)
            a.close()
        if len(events)>1:
            k=min(events)
            a=reader(area,src,'direct')
            i=a._root_id(epochs)
            b=a.meta.number('bits',a.meta.rank('branch_sites',i)-1)
            from vindex_external_audit import bit
            l,r=a._children(i)
            sibling=l if bit(k,b) else r
            offset=a.map.tables['digests'][0]+32*sibling
            a.close()
            with (area/'direct').open('r+b') as f:
                f.seek(offset)
                old=f.read(1)
                f.seek(offset)
                f.write(bytes([old[0]^1]))
            a=reader(area,src,'direct')
            value,proof,_=a.lookup(epochs,k)
            try:
                verify_lookup(plan.roots[-1],k,value,proof)
            except ValueError:
                pass
            else:
                raise AssertionError('changed archived native sibling passed the independent old root')
            a.close()


if __name__=='__main__':
    run({},3)
    run({b'A':[(2,1),(4,9),(4,11),(7,15)]},9)
    run({b'A':[(1,0),(3,2)],b'A!':[(5,4)],b'AB':[(5,5),(8,10)],b'ABA':[(8,7)],b'Z':[(6,6)],
         b'x'*1023:[(2,1),(8,8)],b'x'*1024:[(7,7)],b'x'*1023+b'y':[(8,8)]},10)
    print('all empty, singleton, simultaneous birth, compressed-prefix, sparse historical and tampered original fixtures passed')
