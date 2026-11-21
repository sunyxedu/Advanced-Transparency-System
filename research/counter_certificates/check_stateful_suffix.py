"""An original key selected by an earlier row survives across both certification boundaries."""

from hashlib import sha256
import cbor2

from check_vindex_history import rejected
import checkpoint_manifest as cm
import checkpoint_service as service
from ct_cold_disclosure import TreeHash
import fork_checkpoint as fork
import lagged_view as lag
from rank_page_cover import Directory
from rfc_interval_store import Records


def replay(raw):
    selected=b"initial."
    labels=[]
    for row in raw:
        if row.startswith(b"set "):
            selected=row[4:]
            labels.append([])
        else:
            labels.append([selected])
    return labels


if __name__=="__main__":
    raw=(b"set alpha.",b"value 1",b"set beta.",b"value 2",b"value 3",b"set alpha.",b"value 4",b"value 5")
    labels=replay(raw)
    assert replay(raw[4:5])!=labels[4:5]
    tree=Directory(TreeHash,True)
    for r in raw: tree.append_leaf(TreeHash.leaf(r))
    policy=sha256(b"fixed stateful projection from genesis").digest()
    arc=service.Archive(9,policy,raw_view=(tree,Records(0,raw)))
    m,rows=cm.make(policy,0,raw[:4],labels[:4])
    block=lag.Block.from_rows(m,rows)
    src=fork.source_journal(policy,4,1,fork.append(fork.EMPTY_CHAIN,m.statement()))
    auth=lag.anchors(src,None,policy,9)
    n=0
    for pin in range(len(raw)+1):
        for lo in range(pin+1):
            for hi in range(lo,pin+1):
                for key in (b"alpha.",b"beta.",b"initial."):
                    for latest in (False,True):
                        pkt=lag.open_stateful(arc,[block],4,pin,key,lo,hi,latest)
                        args=(arc.p,auth,pin,tree.at(pin).root,key,lo,hi,latest)
                        got=lag.read_stateful(*args,pkt,replay)
                        truth=tuple((i,raw[i]) for i in range(lo,hi) if key in labels[i])
                        assert got==(truth[-1:] if latest else truth)
                        if lo==4 and hi==5 and pin==8:
                            bad=cbor2.loads(pkt)
                            bad[1]=bad[1][4:]
                            rejected(lag.read_stateful,*args,cbor2.dumps(bad),replay)
                        n+=1
    print("state-dependent historical lookups",n)
