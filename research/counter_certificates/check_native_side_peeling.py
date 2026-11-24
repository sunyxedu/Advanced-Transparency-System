"""Exercise receiver side information, stopping sets, and single-pass native verification."""

from hashlib import sha256
from random import Random

import numpy as np

from client_aided_merkle_history import Policy,Publisher,verify
from native_sibling_peeling import Sketch
from native_streamed_sides import verify_complement
from vindex_external_audit import mpt_join


def checks():
    rng=Random(477)
    np_rng=np.random.default_rng(853)
    small=Sketch([[0]*4,[0]*4,[1]*4,[1]*4],2)
    assert small.schedule((0,1,2),(0,2)) is None
    assert small.schedule((0,1,2),(2,)) is not None
    queries=always_sparse=fallback=refused=0
    for h in (1,3,4,6,9):
        n=1<<h
        allowance=min(n-1,22)
        true=[sha256(rng.randbytes(29)).digest() for _ in range(n)]
        join=lambda j,i,l,r:mpt_join(8*(h-j)+7,l,r)
        native=Publisher(Policy(h,allowance,8,mode='literal'),true,join)
        graphs={j:Sketch.sample(n>>j,allowance>>j,np_rng) for j in range(1,h) if allowance>>j>1}
        bad={j:Sketch([[0]*4]*(n>>j),1) for j in graphs}
        for mapping in (graphs,bad):
            policy=Policy(h,allowance,8,mode='coded',sketches=mapping)
            writer=Publisher(policy,true,join)
            for epoch in range(2):
                changes={i:sha256(true[i]+b'new').digest() for i in range(0,n,5)} if epoch else {}
                if epoch:
                    writer.publish(changes)
                inputs=[changes.get(i,w) for i,w in enumerate(true)]
                reference=Publisher(native.policy,inputs,join)
                assert writer.root==reference.root
                patterns=[[],list(range(min(allowance,n-1))),list(range(0,n,2))[:allowance],list(range(n-1))]
                patterns.extend(sorted(rng.sample(range(n),rng.randrange(1,n))) for _ in range(45))
                for holes in patterns:
                    absent=set(holes)
                    selected={i:w for i,w in enumerate(inputs) if i not in absent}
                    plan=policy.calendar(tuple(selected))
                    wire,charged=writer.history.prove(epoch,plan,inputs.__getitem__,join)
                    reference_plan=native.policy.calendar(tuple(selected))
                    expected,_=reference.history.prove(0,reference_plan,inputs.__getitem__,join)
                    ordinary,raw=verify(policy,writer.root,selected,wire,join,collect=True)
                    stream,recovered=verify_complement(policy,writer.root,holes,iter(selected.items()),wire,join,collect=True)
                    assert raw==expected==recovered and stream['native_joins']==ordinary['native_joins']
                    if len(holes)<=allowance:
                        assert not charged
                    queries+=1
                    always_sparse+=ordinary['sparse_siblings']
                    fallback+=sum(len(s.hidden) for s in plan if s.sketch is not None and s.steps is None)
                    if wire and queries%61==0:
                        try:
                            verify_complement(policy,writer.root,holes,iter(selected.items()),wire[:-1]+bytes([wire[-1]^64]),join)
                        except ValueError:
                            refused+=1
                        else:
                            raise AssertionError('modified native side accepted')
    assert always_sparse and fallback and refused
    return dict(queries=queries,peeled_sides=always_sparse,stopping_set_fallback_sides=fallback,corruptions_rejected=refused)


if __name__=='__main__':
    print(checks())
