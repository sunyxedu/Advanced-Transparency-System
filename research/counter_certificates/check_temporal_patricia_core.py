"""Exercise temporal and ordinary proofs, including changed live values, absence, and proof order."""

from hashlib import sha256
from random import Random

from balance_radix import Head
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from joint_binary_map import JointDirectory
import nested_binary_control as typed
import nested_postings as posting
import nested_terminal as terminal
from packed_digit_runs import require
from temporal_patricia_directory import Bank,encode,decode


def bumped(old,time,key):
    head=old.get(key)
    seed=b'' if head is None else head.posting
    return Head(time,1 if head is None else 1+head.count,sha256(seed+time.to_bytes(8,'big')).digest())


def excluded(call):
    try:call()
    except ValueError:return
    raise AssertionError('accepted an invalid native temporal read')


def separation():
    sizes={}
    for h in (2,4,6,8,10):
        # No exact hash preimages are assumed. One sampled name per short prefix
        # suffices, with the remaining 254-h routed bits completely unrestricted.
        bins={};trials=0;false=None
        while len(bins)<1<<h or false is None:
            name=('history-witness-key-'+str(trials)).encode();trials+=1;k=route(name)
            if k>>255:false=k
            if k>>254==0:bins.setdefault(k>>(254-h),(k,name))
        native=JointDirectory();y,first=bins[0]
        belt=terminal.Frontier();before=typed.head(belt.append_leaf(posting.atom(0,TreeHash.leaf(first+b' 0'))))
        native.put_batch({y:before});initial=native.node
        later={}
        for j,(k,name) in sorted(bins.items()):
            active=belt if k==y else terminal.Frontier()
            later[k]=typed.head(active.append_leaf(posting.atom(j+1,TreeHash.leaf(name+b' 1'))))
        native.put_batch(later)
        sizes[h]=[]
        for reuse in (False,True):
            bank=Bank()
            prev=encode(initial,[y],[before],bank,at=1,reuse=reuse)
            decode(prev,initial.digest,[y],[before],bank,at=1,reuse=reuse)
            wire=encode(native.node,[false],[None],bank,at=1+(1<<h),reuse=reuse)
            stats=decode(wire,native.root,[false],[None],bank,at=1+(1<<h),reuse=reuse)
            sizes[h].append((len(wire),stats['forks'],stats['leaves']))
        assert sizes[h][0][1:]==(h,1) and sizes[h][1]==(68,1,0)
    return sizes


def randomized():
    rng=Random(0xADBB21);checked=0
    for _ in range(28):
        pool=rng.sample(range(1<<16),80)
        routes=[(x<<225)|(x*71) for x in pool]
        directory=JointDirectory();values={};roots=[];clock=0
        for end in (8,16,30,48,80):
            for t in range(clock+1,end+1):
                k=rng.choice(routes[:min(t+2,60)]);values[k]=bumped(values,t,k)
                directory.put_batch({k:values[k]})
            roots.append((end,directory.node,dict(values)));clock=end
        for sorting in (roots,list(reversed(roots)),rng.sample(roots,len(roots))):
            for reuse in (False,True):
                bank=Bank()
                for t,node,real in sorting:
                    keys=rng.sample(routes,rng.randrange(0,22));heads=[real.get(k) for k in keys]
                    data=encode(node,keys,heads,bank,at=t,reuse=reuse,depth=rng.choice((0,0,1,2)))
                    decode(data,node.digest,keys,heads,bank,at=t,reuse=reuse);checked+=len(keys)
                keys=list(real)[:1]
                excluded(lambda:decode(b'',node.digest,keys,[None],bank,at=t,reuse=reuse))
    return checked


def direction_checks():
    directory=JointDirectory();v={};x,y=0,1<<254
    v[x]=bumped(v,1,x);directory.put_batch({x:v[x]});old=directory.node
    v[y]=bumped(v,2,y);directory.put_batch({y:v[y]})
    def detailed(node,at,keys,b):
        d=encode(node,keys,[v[k] for k in keys],b,at=at)
        decode(d,node.digest,keys,[v[k] for k in keys],b,at=at)
    past=Bank();detailed(old,1,[x],past)
    excluded(lambda:decode(b'',directory.root,[y],[None],past,at=2))
    after=Bank();detailed(directory.node,2,[x,y],after)
    assert decode(b'',old.digest,[y],[None],after,at=1)['cross_time_terminals']==1
    excluded(lambda:decode(b'',old.digest,[y],[v[y]],after,at=1))
    assert decode(b'',old.digest,[x],[v[x]],after,at=1)['cross_time_terminals']==1


if __name__=='__main__':
    result=separation();direction_checks();print('independent routed lookups',randomized(),'static/temporal',result)
