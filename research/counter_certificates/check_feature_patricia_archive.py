from hashlib import sha256
from io import BytesIO

from balance_radix import Head
from ct_balance_log import route
from feature_patricia_archive import Directory,Disk,Tests,combine,verify


def check():
    keys = [b'A',b'B',b'C',b'D',b'E',b'F',b'G',b'H']
    # This decision tree is allowed to mix both fields, to skip bits, and to route
    # future previously unseen names to either side of a formerly compressed prefix.
    skeleton = (1,4,(0,6,route(b'A'),route(b'B')),(1,9,(0,7,route(b'C'),route(b'D')),route(b'E')))
    live=Directory(32,skeleton)
    states=[{}]
    for epoch in range(1,22):
        prev=states[-1]
        selected=[name for j,name in enumerate(keys) if (epoch*3+j)%5==0 or (epoch==15 and j%2)]
        rows=[]
        new=prev.copy()
        for name in selected:
            old=prev.get(name)
            value=Head(epoch,(old.count if old else 0)+1,sha256(name+bytes([epoch])).digest())
            rows.append((name,route(name),value));new[name]=value
        live.append(rows);states.append(new)
    store=combine(32,[(live,'local')],[(0,e) for e in range(len(states))])
    data=BytesIO();store.packed(data)
    disk=Disk(data,32)
    checks=0
    for e,known in enumerate(states):
        assert disk.root(e)==live.root(e)
        for name in [*keys,b'I',b'AX']:
            p=disk.proof(e,name)
            assert verify(Tests(32),disk.root(e),name,p)==known.get(name)
            if len(p)>81:
                changed=bytearray(p);changed[82]^=1
                try:verify(Tests(32),disk.root(e),name,bytes(changed))
                except ValueError:pass
                else:raise AssertionError('accepted changed bit test')
            checks+=1
    print(checks,'cold historical two-field proofs with post-training insertions and changed-test rejections')


if __name__=='__main__':check()
