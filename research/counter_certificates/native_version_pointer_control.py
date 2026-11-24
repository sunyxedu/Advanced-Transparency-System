"""Direct child-version pointer controls with packed rows, optional boundary hashes and shared block reads."""

import os
from pathlib import Path

from ct_semantic_index import varint
from native_version_pages import Reader,ROW,HEADER,OUTSIDE,NOTHING
from packed_digit_runs import require
from vindex_external_audit import EMPTY,U64,bit,valid_name


MAGIC=b'VIptr001'


def pack(history,owner,budget,path,*,order='native',boundary=False):
    path=Path(path)
    path.mkdir(parents=True,exist_ok=True)
    rows,sites=history.rows,history.sites
    ids=list(range(1,len(rows)))
    if order=='chronological':
        ids.sort(key=lambda i:(rows[i][0],sites[i]))
    elif order=='cluster-clock':
        ids.sort(key=lambda i:(owner[sites[i]],rows[i][0],sites[i]))
    elif order=='cluster-site':
        ids.sort(key=lambda i:(owner[sites[i]],sites[i],rows[i][0]))
    else:
        require(order=='native','unknown direct-pointer order')
    addresses=[NOTHING]*len(rows)
    base=0
    for i in ids:
        addresses[i]=base
        _,_,code,a,b,_=rows[i]
        base+=ROW.size
        if boundary and code:
            base+=32*sum(owner[sites[i]]!=owner[sites[v]] for v in (a,b))
    with (path/'pages').open('wb') as out:
        for i in ids:
            _,_,code,a,b,h=rows[i]
            hidden=[]
            if code:
                links=[]
                for child in (a,b):
                    distant=boundary and owner[sites[i]]!=owner[sites[child]]
                    links.append(addresses[child] | (OUTSIDE if distant else 0))
                    if distant:
                        hidden.append(rows[child][-1])
                a,b=links
            out.write(ROW.pack(code,a,b,h)+b''.join(hidden))
        require(out.tell()==base,'direct pointer extent differs')
    with (path/'roots').open('wb') as out:
        out.write(HEADER.pack(MAGIC,budget,len(history.roots)))
        for root in history.roots:
            out.write(U64.pack(addresses[root]))
    return dict(bytes=base,root_index=(path/'roots').stat().st_size)


class PointerReader(Reader):
    magic=MAGIC

    def __init__(self,path,original_fields):
        super().__init__(path,original_fields)
        self.extent=os.fstat(self.f['pages'].fileno()).st_size

    def batch(self,epoch,keys):
        require(0<=epoch<self.epochs and all(map(valid_name,keys)),'invalid historical direct-pointer query')
        root=U64.unpack(self._take('roots',HEADER.size+epoch*8,8))[0]
        if root==NOTHING:
            return EMPTY,[(None,b'',None) for _ in keys]
        blocks={}
        terminals={}
        def take(off,size):
            require(0<=off and off+size<=self.extent,'invalid direct-pointer archive extent')
            first=off//self.budget
            last=(off+size-1)//self.budget
            for j in range(first,last+1):
                if j not in blocks:
                    base=j*self.budget
                    blocks[j]=self._take('pages',base,min(self.budget,self.extent-base))
            start=off%self.budget
            if first==last:
                return blocks[first][start:start+size]
            return b''.join(blocks[j] for j in range(first,last+1))[start:start+size]
        results=[]
        for key in keys:
            at=root
            last=-1
            siblings=[]
            while True:
                code,left,right,_=ROW.unpack(take(at,ROW.size))
                if not code:
                    results.append(self.terminal(left,right,key,siblings,terminals))
                    break
                b=code-1
                require(last<b<8192,'noncanonical direct-pointer path')
                last=b
                side=bit(key,b)
                child,sibling=(right,left) if side else (left,right)
                if sibling&OUTSIDE:
                    pos=at+ROW.size+(32 if not side and left&OUTSIDE else 0)
                else:
                    pos=sibling+ROW.size-32
                siblings.append(varint(b)+take(pos,32))
                at=child & (OUTSIDE-1)
        result=take(root+ROW.size-32,32)
        self.stats['aligned_page_blocks']+=len(blocks)
        return result,results
