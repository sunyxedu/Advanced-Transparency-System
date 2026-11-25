"""Materialize every historical digit/column Merkle node and navigate by content-addressed earlier row hash."""

from collections import defaultdict
from functools import lru_cache
from array import array
from pathlib import Path
import mmap
import struct

import backward_radix_rows as rd
import birth_predecessors
from compare_backward_joint import local_split
from external_prefix_caps import encode,decode
from packed_digit_runs import require


@lru_cache(maxsize=256)
def geometry(shape):
    roots=[];cursor=0
    for _,b in shape:
        roots.append(cursor);cursor+=2*(1<<b)-1
    return roots,cursor


def subtree_offsets(a,n,selected,at,kind):
    if not selected:
        yield at;return
    if n==1:return
    k=local_split(a,n,kind);m=a+k
    yield from subtree_offsets(a,k,[v for v in selected if v<m],at+1,kind)
    yield from subtree_offsets(m,n-k,[v for v in selected if v>=m],at+2*k,kind)


def leaf_offset(count,i,kind):
    start=0;at=0
    while count>1:
        left=local_split(start,count,kind)
        if i<start+left:
            at+=1;count=left
        else:
            at+=2*left;start+=left;count-=left
    return at


def pack_tree(nodes,domain):
    def visit(a,n):
        if n==1:return [nodes[a]]
        k=local_split(a,n,domain)
        l=visit(a,k);r=visit(a+k,n-k)
        return [rd.join(domain,l[0],r[0]),*l,*r]
    values=visit(0,len(nodes));return b''.join(values),values[0]


class Complete:
    def __init__(self,folder,archive,*,create):
        self.folder=Path(folder)
        self.positions=array('Q')
        path=self.folder/'full-merkle.words';index=self.folder/'full-merkle.offsets'
        if create:
            require(archive.tables is not None,'missing honest source pointer data for materialization')
            self.rows=archive.bank;self.bodies=[p.wire() for p in archive.bodies];self.cuts=archive.cuts
            self.births=archive.births;self.ids=archive.ids;self.profile=archive.writer.profile
            (self.folder/'full-row-bodies.cbor').write_bytes(encode(self.bodies))
            (self.folder/'full-issuance.cbor').write_bytes(encode([self.profile,self.cuts]))
            with (self.folder/'full-row-metadata').open('wb') as f:
                for r in self.rows:f.write(struct.pack('>QQ32s32s',r.slot,r.slots,r.body,r.root))
            with (self.folder/'full-digest-order').open('wb') as f:
                for r in sorted(self.rows,key=lambda r:r.root):f.write(struct.pack('>Q',r.seq))
            with path.open('wb') as output:
                for r,ids in zip(self.rows,archive.tables,strict=True):
                    self.positions.append(output.tell()//32)
                    columns=[]
                    for table in ids:
                        v=[self.rows[s-1].root if s else rd.ZERO for s in table]
                        data,root=pack_tree(v,b'RdTab001');output.write(data);columns.append(root)
                    data,root=pack_tree(columns,b'RdCol001');output.write(data)
                    require(rd.row_hash(*r.meta(),root)==r.root,'different materialized historical row root')
            with index.open('wb') as out:self.positions.tofile(out)
        else:
            self.rows=[rd.Row(i,*fields) for i,fields in enumerate(struct.iter_unpack('>QQ32s32s',
                  (self.folder/'full-row-metadata').read_bytes()),1)]
            self.bodies=decode((self.folder/'full-row-bodies.cbor').read_bytes())
            self.profile,self.cuts=decode((self.folder/'full-issuance.cbor').read_bytes())
            require(len(self.bodies)==len(self.rows) and self.cuts[-1]==len(self.rows),'bad literal archive high water')
            self.births=None;self.ids={None:0}
            for row,body in zip(self.rows,self.bodies,strict=True):
                k=body[0]
                if k not in self.ids:
                    self.ids[k]=row.slot
                    self.births=birth_predecessors.insert(self.births,k,row.slot)
            with index.open('rb') as stream:self.positions.fromfile(stream,len(self.rows))
        self.sorted_ids=[v for (v,) in struct.iter_unpack('>Q',(self.folder/'full-digest-order').read_bytes())]
        require(len(self.sorted_ids)==len(self.rows),'missing old row digest ordinal')
        self.file=path.open('rb');self.map=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ)
        self.reads=0
        self.reverse_reads=0

    def close(self):
        self.map.close();self.file.close()

    def word(self,i):
        self.reads+=1
        return self.map[32*i:32*i+32]

    def earlier(self,label):
        lo=0;hi=len(self.sorted_ids)
        while lo<hi:
            mid=(lo+hi)//2;self.reverse_reads+=1
            v=self.rows[self.sorted_ids[mid]-1].root
            if v<label:lo=mid+1
            else:hi=mid
        require(lo<len(self.rows) and self.rows[self.sorted_ids[lo]-1].root==label,'unknown stored row hash')
        return self.sorted_ids[lo]

    def cell_addresses(self,row):
        shape=rd.digit_layout(row.slots,self.profile);offsets,_=geometry(shape)
        base=self.positions[row.seq-1]
        tables=[]
        for (z,b),off in zip(shape,offsets,strict=True):
            result=[]
            for digit in range(1<<b):
                label=self.word(base+off+leaf_offset(1<<b,digit,b'RdTab001'))
                result.append(0 if label==rd.ZERO else self.earlier(label))
            tables.append(result)
        return tables

    def prove(self,epoch,names):
        seq=self.cuts[epoch];last=self.rows[seq-1]
        targets=[self.ids[birth_predecessors.at(self.births,k,last.slots-1)] for k in names]
        edges=defaultdict(lambda:defaultdict(dict));terms=set()
        for goal in set(targets):
            curr=seq
            while True:
                row=self.rows[curr-1];groups=edges[curr]
                if row.slot==goal:
                    terms.add(curr);break
                shape=rd.digit_layout(row.slots,self.profile)
                j=rd.divergence(shape,goal,row.slot);z,b=shape[j];i=rd.digit(goal,z,b)
                table=geometry(shape)[0][j]
                label=self.word(self.positions[curr-1]+table+leaf_offset(1<<b,i,b'RdTab001'))
                before=self.earlier(label);require(before<curr,'invalid old content address')
                groups[j][i]=before;curr=before
        result=[]
        for curr,groups in sorted(edges.items()):
            row=self.rows[curr-1];shape=rd.digit_layout(row.slots,self.profile)
            offsets,col=geometry(shape);base=self.positions[curr-1]
            payload=self.bodies[curr-1] if curr in terms else row.body
            links=[]
            for j,digs in sorted(groups.items()):
                _,b=shape[j]
                positions=subtree_offsets(0,1<<b,digs,base+offsets[j],b'RdTab001')
                links.append([j,sorted(digs.items()),b''.join(self.word(i) for i in positions)])
            if groups:
                positions=subtree_offsets(0,len(shape),groups,base+col,b'RdCol001')
                frontier=b''.join(self.word(i) for i in positions)
            else:frontier=self.word(base+col)
            result.append([curr,row.slot,row.slots,payload,links,frontier])
        return [targets,result]
