"""Cross-check ordinary and jointly opened backward routes against one another at strictly old cuts."""

from copy import deepcopy
from random import Random

from backward_radix_service import Archive,read_key
from compare_backward_joint import Data,batch_read
from external_prefix_caps import decode,encode


def reject(f):
    try:f()
    except (ValueError,AssertionError,KeyError,IndexError,TypeError):return
    raise AssertionError('accepted a corrupted history')


def test():
    rng=Random(13041);counts=mutations=0
    for k in (1,2):
        a=Archive(k,capture=True);n=0
        names=[f'k-{i:03d}'.encode() for i in range(40)]
        for t in range(35):
            chosen=rng.sample(names,rng.randrange(0,8))
            g={key:[n+i] for i,key in enumerate(chosen)}
            n+=max(1,len(chosen));a.publish(n,g)
        data=Data(a)
        for e in range(len(a.cuts)):
            seq=a.cuts[e]
            requested=sorted(set(rng.sample(names,7)+[b'!!absent!!',b'zzzz']))
            expected={}
            for key in requested:
                direct,body=a.key(e,key)
                real=read_key(seq,a.bank[seq-1].root,key,k,direct)
                expected[key]=None if real is None else real.post
            for mode in ('native','address'):
                root=a.bank[seq-1].root if mode=='native' else data.feed.at(seq).root
                p=decode(encode(data.proof(e,requested,mode=mode)))
                assert batch_read(seq,root,requested,k,p,mode)==expected
                if mode=='native':
                    assert encode(data.proof(e,requested,full=True))==encode(p)
                if e:
                    changed=deepcopy(p);changed[0][0]=1<<32
                    reject(lambda:batch_read(seq,root,requested,k,changed,mode))
                    reject(lambda:batch_read(seq,bytes(32),requested,k,p,mode));mutations+=2
                counts+=1
    print(dict(historic_batches=counts,corruptions=mutations))


if __name__=='__main__':test()
