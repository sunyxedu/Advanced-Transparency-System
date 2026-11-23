"""Small explicit registration and omitted/duplicated-subtree checks for the cyclic baseline."""

from hashlib import sha256

from traffic_aware_archive import Cold,Hot,Routes,pack_book
from traffic_linked_directory import EMPTY,HistoricalOrder,LinkedStore,Publisher,answer,decode,edits,read
from traffic_linked_transition import make,verify


def reject(fn):
    try:fn()
    except (ValueError,IndexError):return
    raise AssertionError('invalid adjacency proof accepted')


def check():
    stages=[[20],[4,9,15,27,33,97],[0,7,20,80,101],[5,8,11,34],[],[20,97]]
    shapes={1:None,3:((4,9),(20,97)),5:(33,(0,27))}
    # Vary the tree topology, including at a release with no semantic changes.
    store=LinkedStore();pub=Publisher();born={};heads={};roots=[0];evidence=[];hot=Hot(None,store);cold=Cold(store)
    states=[{}]
    for e,keys in enumerate(stages,1):
        norm=[]
        for k in keys:
            h=sha256(bytes((e,k))).digest();norm.append((k,heads.get(k),h));heads[k]=h;born.setdefault(k,e)
        changes=pub.advance(norm);refresh=e in shapes
        if refresh:hot=Hot(shapes[e],store);cold=Cold(store)
        values=[(k,pub.live[k]) for k in sorted(pub.live,key=lambda k:(born[k],k))] if refresh else [(k,v) for k,_,v in changes]
        a=hot.put((k,v) for k,v in values if k in hot.leaves);b=cold.put((k,v) for k,v in values if k not in hot.leaves)
        roots.append(store.join(a,b));states.append(dict(heads));evidence.append((norm,changes))
    names=sorted(born);packed,_=store.encode(roots,names,True);nodes,hashes,mass,roots=decode(packed,names)
    routes=Routes(pack_book(born,list(shapes.items())));order=HistoricalOrder(born,len(stages))
    verified=EMPTY;wires=[]
    for e,(norm,changes) in enumerate(evidence,1):
        wire=make(nodes,hashes,mass,roots,routes,e,norm,changes);wires.append(wire)
        verified,w=verify(verified,norm,wire);assert verified==hashes[roots[e]]
    for e in range(len(stages)+1):
        for k in range(105):
            result=read(hashes[roots[e]],k,answer(nodes,hashes,roots,routes,order,e,k))
            assert result==states[e].get(k)
    h=bytes(32);reject(lambda:edits([(7,None,h)],{4:(5,h)},False))
    reject(lambda:edits([(4,None,h)],{4:(5,h)},False))
    reject(lambda:edits([(4,h,h)],{4:(5,bytes([1])*32)},False))
    wrong=bytearray(wires[1]);wrong[-1]^=1
    reject(lambda:verify(hashes[roots[1]],evidence[1][0],bytes(wrong)))
    noop=b'TAdelta1\x01'+hashes[roots[-1]]
    reject(lambda:verify(hashes[roots[-1]],[],noop+b'\0'))
    reject(lambda:verify(hashes[roots[-1]],[],noop+b'\x03\x01\x00\x01\x00'))
    reject(lambda:read(hashes[roots[-1]],7,answer(nodes,hashes,roots,routes,order,len(stages),4)))
    print('735 historical membership/gap checks, six root-to-root splice/reconfiguration proofs and seven invalid witnesses')


if __name__=='__main__':check()
