"""Compare causal current-map publications and exact native hash counts against genuine VIndex histories."""

from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_vindex_dated_storage import AREA,LARGE,OLD
from live_vindex_release import LiveVIndex
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_external_audit import EMPTY,VALUE,mpt_join,mpt_leaf


def test_cases():
    m=LiveVIndex()
    k=b'x'*1024
    data=lambda i:VALUE.pack(i*8,i*32,i+1,sha256(str(i).encode()).digest())
    require(m.publish([])==EMPTY,'invalid canonical empty state')
    require(m.publish([(k,data(0))])==mpt_leaf(k,data(0)[-32:]),'changed singleton')
    prior=m.root
    ticket=VALUE.pack(8,32,1,data(0)[-32:])
    require(m.publish({k:ticket})==prior and m.fetch(prior)==(None,k,ticket)
            and m.stats['leaf_hashes']==m.stats['fork_hashes']==0,'metadata-only repair rehashed a native object')
    for bad in ([(k,ticket),(k,ticket)],[(b'invalid space',ticket)],[(b'x',b'bad')]):
        try:m.publish(bad)
        except ValueError:pass
        else:raise AssertionError('accepted invalid VIndex batch')
        require(m.root==prior and m.fetch(prior)==(None,k,ticket),'rejected publication changed old state')
    # The long path exceeds the usual Python recursion depth.
    m.publish([(b'x'*i,data(i)) for i in range(1,1024)])
    require(len(m.nodes)==2047,'stale or missing nodes in long current map')
    before=len(m.nodes)
    m.publish({k:data(1024)})
    require(len(m.nodes)==before and m.stats['fork_hashes']==1023,'did not hash precisely the true dirty path')
    check_reachable(m)


def check_reachable(m):
    seen=set()
    todo=[m.root] if m.root!=EMPTY else []
    while todo:
        h=todo.pop()
        if h in seen:
            raise AssertionError('a native node is used twice')
        seen.add(h)
        test,a,b=m.fetch(h)
        if test is None:
            require(mpt_leaf(a,b[-32:])==h,'unbound live VIndex leaf')
        else:
            require(mpt_join(test,a,b)==h,'unbound live VIndex fork')
            todo.extend((a,b))
    require(seen==m.nodes.keys() and len(seen)==max(0,2*len(m.tickets)-1),'retained unreachable old native states')


def real(name):
    folder=LARGE if name=='go262144' else OLD/name/'dated'
    plan=NativePlan(folder)
    names=(folder/'keys').read_bytes()
    values=(folder/'values').read_bytes()
    events=[[] for _ in range(plan.epochs+1)]
    for k,a in enumerate(plan.key_offsets):
        key=names[a+2:a+2+int.from_bytes(names[a:a+2],'big')]
        dates=plan.site_epochs[len(plan.splits)+k]
        for ordinal,e in enumerate(dates,plan.leaf_starts[k]):
            ticket=values[ordinal*VALUE.size:(ordinal+1)*VALUE.size]
            events[e].append((key,ticket))
    m=LiveVIndex()
    history=[]
    rng=Random(54102)
    cpu=0
    for e,one in enumerate(events):
        # A publisher receives only the present batch. Future samples belong to the checker.
        rng.shuffle(one)
        begin=process_time()
        new=m.publish(iter(one))
        cpu+=process_time()-begin
        require(new==plan.roots[e],'causal stock-root mismatch')
        for key,ticket in one:
            require(m.fetch(mpt_leaf(key,ticket[-32:]))==(None,key,ticket),'wrong current genuine posting locator')
        history.append(dict(m.stats,epoch=e,map=new.hex()))
    check_reachable(m)
    leaves=sum(v['leaf_hashes'] for v in history)
    forks=sum(v['fork_hashes'] for v in history)
    require(leaves==len(plan.counts) and forks==plan.branch_rows,'published intermediate or missing native hashes')
    out=dict(case=name,epochs=plan.epochs,leaf_hashes=leaves,fork_hashes=forks,current_nodes=len(m.nodes),
             current_keys=len(m.tickets),publisher_cpu=cpu,history=history)
    target=AREA/name/'live.json'
    target.write_text(json.dumps(out,indent=2)+'\n')
    print(name,leaves,forks,len(m.nodes),cpu,flush=True)


if __name__=='__main__':
    import sys
    if sys.argv[1]=='edge':
        test_cases()
    else:
        real(sys.argv[1])
