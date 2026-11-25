"""Add the native packed individual AVL opening to the joint contour and original packet choices."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
from time import process_time

from check_version_page_service import load
from compare_backward_aux import avl_prove
from compare_backward_costs import watch_hashes
from compare_backward_service import receive,wire,unpack
from compare_backward_workload import AREA,compress
from external_prefix_caps import encode,decode
from grouped_incidence_avl import GENESIS
from grouped_incidence_codec import pack
import grouped_incidence_neighbor_query as native
from grouped_incidence_neighbors import epoch
from packed_digit_runs import require


def run(case):
    f=AREA/case;folder=f/'packets';js=f/'comparison.json'
    previous=json.loads(js.read_bytes());qs=decode((f/'schedule').read_bytes())
    _,dates,rows,raw,posts,*_=load(case)
    scopes=decode((f/f'compile-{len(dates)}.scopes').read_bytes())
    batches=[defaultdict(list) for _ in dates]
    for k,ps in posts.items():
        for p in ps:batches[bisect_left(dates,p+1)][k].append((p,raw.layers[0][p]))
    snaps=[];pin=GENESIS;tree=None
    for i,g in enumerate(batches,1):
        pin,tree,_,_=epoch(pin,sorted(g.items()),old=tree,stage=i)
        require(pin.fields()==scopes[i-1][7],'wrong native AVL source')
        snaps.append((pin,tree))
    saved=0
    for i,(q,report) in enumerate(zip(qs,previous['prices'],strict=True)):
        _,e,n,root,requests=q;active=[k for k in requests if k[1]<k[2]]
        if not active:continue
        pin,tree=snaps[e-1];path=folder/f'{i}.avl';prior=path.read_bytes();start=receive(scopes[e-1],q,prior)
        _,common=unpack(prior);rc,_=compress(common,major=len(encode(common))>300000)
        base=[];packed=[]
        for k,lo,hi,last in active:
            original,_,_=native.serve(pin,tree,posts,n,k,lo,hi,latest=last)
            base.append(original);packed.append(pack(pin,lo,hi,last,original))
        choose=[min((a,b),key=lambda x:len(compress(x)[0])) for a,b in zip(base,packed,strict=True)]
        for items in (packed,choose):
            proof=[0,items];pkt,codec=wire('avl',proof,common,rc)
            if len(pkt)>=len(prior):continue
            t=process_time();current=receive(scopes[e-1],q,pkt);cpu=process_time()-t
            require(current==start,'compact historical authentication changed actual answer')
            with watch_hashes() as costs:
                require(receive(scopes[e-1],q,pkt)==start,'alternate matching failed')
            h=sha256(pkt).hexdigest();out=dict(bytes=len(pkt),codec=codec,selected_mode=0,verified_cpu_ms=cpu*1000,
                    sha256_calls=costs[0],sha256_compression_blocks=costs[1],wire_sha256=h)
            old=report['arms']['avl'];out['guard_only']=dict(out);out.update(compressed_index=len(compress(['avl',proof])[0]),
                     whole_candidates=old['whole_candidates']+2,fresh_cpu_ms=cpu*1000)
            report['arms']['avl']=out;prior=pkt;path.write_bytes(pkt);(folder/f'{i}.avl.guard').write_bytes(pkt);saved+=1
    js.write_text(json.dumps(previous,indent=2)+'\n');print(case,'improved AVL candidates',saved)


if __name__=='__main__':run(sys.argv[1])
