"""Externally transpose original VIndex updates and emit all historical native MPT roots and child pointers."""

from collections import Counter
from hashlib import sha256
from itertools import groupby
import os
from pathlib import Path
from struct import Struct,pack
from subprocess import run

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_history import LEFT,OPEN,RIGHT,JOIN,Opening


NODE=Struct('>QQHQQ32s')
VALUE=Struct('>QQQ32s')
U64=Struct('>Q')
EMPTY=sha256(b'').digest()


def valid_name(k):return type(k) is bytes and 1<=len(k)<=1024 and all(33<=x<=126 for x in k)


def mpt_leaf(key,value):return sha256(b'\0'+varint(len(key))+key+b' '+value).digest()
def mpt_join(bit,left,right):return sha256(b'\1'+varint(bit)+left+right).digest()


def split(a,b):
    common=0
    while common<min(len(a),len(b)) and a[common]==b[common]:common+=1
    x=a[common] if common<len(a) else 0
    y=b[common] if common<len(b) else 0
    require(x!=y,'equal sorted native keys')
    return 8*common+8-(x^y).bit_length()


def bit(key,index):
    i,j=divmod(index,8)
    c=key[i] if i<len(key) else 0 if i==len(key) else 255
    return (c>>(7-j))&1


def externally_sort(rows,area,memory):
    """GNU sort on actual canonical names; a space sorts below their entire permitted alphabet."""
    start=area/'events.source';end=area/'events.sorted';count=0
    with start.open('wb') as out:
        for epoch,position,key in rows:
            require(valid_name(key) and 0<epoch<1<<64 and 0<=position<1<<64,'invalid original emitted key or date')
            out.write(key+b' '+f'{position:016x} {epoch:016x}\n'.encode());count+=1
    run(['sort','--parallel=1','--batch-size=12','-S',memory,'-T',str(area),'-o',str(end),str(start)],
        env=dict(os.environ,LC_ALL='C'),check=True)
    def read():
        with end.open('rb') as f:
            for row in f:
                key,p,t=row.rstrip(b'\n').split(b' ')
                yield key,int(t,16),int(p,16)
    require(start.stat().st_size==end.stat().st_size,'external sort truncated its input')
    return read(),dict(count=count,sort_input_bytes=start.stat().st_size)


class NodeTape:
    def __init__(self,path,block_rows=64,*,readonly=False):
        require(type(block_rows) is int and block_rows>0,'invalid timeline block size')
        self.path=path;self.width=block_rows;self.chunk=block_rows*NODE.size;self.reads=0;self.writes=0
        self.file=path.open('rb' if readonly else 'w+b',buffering=0)
        self.total=path.stat().st_size//NODE.size if readonly else 0
        self.current=None if readonly else bytearray();self.first=self.total if readonly else 0

    def add(self,epoch,nxt,test,x,y,digest):
        self.current.extend(NODE.pack(epoch,nxt,test,x,y,digest));self.total+=1
        if len(self.current)==self.chunk:self.flush()
        return self.total

    def flush(self):
        if self.current:
            require(self.file.write(self.current)==len(self.current),'short native row write')
            self.writes+=1;self.current=bytearray();self.first=self.total

    def block(self,page):
        if self.current is not None and page*self.width==self.first:return self.current
        self.reads+=1
        return os.pread(self.file.fileno(),self.chunk,page*self.chunk)

    def close(self):
        self.flush();self.file.close()


class Cursor:
    def __init__(self,tape,index):
        self.tape=tape;self.page=-1;self.data=None;self.at(index)

    def at(self,index):
        self.index=index
        if not index:self.v=None;return
        require(0<index<=self.tape.total,'broken native history link')
        page,offset=divmod(index-1,self.tape.width)
        if page!=self.page:self.data=self.tape.block(page);self.page=page
        self.v=NODE.unpack_from(self.data,offset*NODE.size)

    def advance(self):self.at(self.v[1])


class ExternalAudit:
    def __init__(self,folder,*,block_rows=64,existing=False):
        self.folder=Path(folder);self.folder.mkdir(exist_ok=True,parents=True)
        self.tape=NodeTape(self.folder/'nodes',block_rows,readonly=existing);self.stats=Counter()
        self.files={n:(self.folder/n).open('rb' if existing else 'w+b') for n in ('keys','values','positions','perfect','roots')}
        self.last=None;self.pending=[];self.head=0

    def close(self):
        self.tape.close()
        for f in self.files.values():f.close()

    def write_leaf_history(self,key,it):
        key_ref=self.files['keys'].tell();self.files['keys'].write(pack('>H',len(key))+key)
        pos_start=self.files['positions'].tell();hash_start=self.files['perfect'].tell()
        peaks=[];count=0;when=0;old_pos=-1;top=0
        def output(t):
            value=peaks[-1]
            for other in reversed(peaks[:-1]):value=TreeHash.join(other,value);self.stats['value_root_folds']+=1
            version=self.files['values'].tell()
            self.files['values'].write(VALUE.pack(pos_start,hash_start,count,value))
            self.stats['mpt_leaf_hashes']+=1
            return self.tape.add(t,top,0,key_ref,version,mpt_leaf(key,value))
        for _,epoch,p in it:
            require(p>old_pos and 1<=epoch<=self.limit and epoch>=when,'unordered, out-of-calendar or duplicated sorted posting')
            if when and when!=epoch:top=output(when)
            self.files['positions'].write(U64.pack(p));digest=TreeHash.leaf(U64.pack(p));n=count
            self.files['perfect'].write(digest);self.stats['value_leaves']+=1
            while n&1:
                digest=TreeHash.join(peaks.pop(),digest);self.files['perfect'].write(digest);n>>=1
                self.stats['value_perfect_joins']+=1
            peaks.append(digest);count+=1;old_pos=p;when=epoch
        return output(when)

    def merge(self):
        b,left=self.pending.pop();a=Cursor(self.tape,left);r=Cursor(self.tape,self.head);first=self.tape.total+1
        while a.index and r.index:
            t=max(a.v[0],r.v[0]);lidx,ridx=a.index,r.index;h=mpt_join(b,a.v[-1],r.v[-1])
            if a.v[0]==t:a.advance()
            if r.v[0]==t:r.advance()
            more=a.index and r.index
            following=self.tape.total+2 if more else a.index or r.index
            self.tape.add(t,following,b+1,lidx,ridx,h);self.stats['mpt_fork_hashes']+=1
        self.head=first

    def build(self,sorted_rows,epochs):
        require(type(epochs) is int and 0<=epochs<1<<64 and self.tape.current is not None and not hasattr(self,'limit'),
                'a fresh external audit and valid calendar are required')
        self.limit=epochs
        for k,items in groupby(sorted_rows,key=lambda r:r[0]):
            if self.last is not None:
                require(self.last<k,'external key order violated');b=split(self.last,k)
                while self.pending and self.pending[-1][0]>b:self.merge()
                require(not self.pending or self.pending[-1][0]<b,'invalid adjacent key LCP')
                self.pending.append((b,self.head))
            self.stats['keys']+=1;self.stats['peak_open_branches']=max(len(self.pending),self.stats['peak_open_branches'])
            self.head=self.write_leaf_history(k,items);self.last=k
        while self.pending:self.merge()
        c=Cursor(self.tape,self.head)
        for t in range(epochs,-1,-1):
            if c.index and c.v[0]>t:c.advance()
            require(not c.index or c.v[0]<=t,'skipped an original release')
            self.files['roots'].write(U64.pack(c.index))
        require(not c.index,'missing genesis root')
        self.tape.flush()
        for f in self.files.values():f.flush()
        self.stats.update(history_rows=self.tape.total,history_block_reads=self.tape.reads,history_block_writes=self.tape.writes)

    def _take(self,kind,off,n):
        data=os.pread(self.files[kind].fileno(),n,off);require(len(data)==n,'truncated native history archive');return data

    def root(self,epoch):
        epochs=os.fstat(self.files['roots'].fileno()).st_size//8-1
        require(isinstance(epoch,int) and 0<=epoch<=epochs,'invalid native epoch')
        i=U64.unpack(self._take('roots',(epochs-epoch)*8,8))[0]
        return i,Cursor(self.tape,i).v[-1] if i else EMPTY

    def lookup(self,epoch,key):
        require(valid_name(key),'noncanonical point key');root,_=self.root(epoch)
        if not root:return None,b'',None
        c=Cursor(self.tape,root);trail=[]
        while c.v[2]:
            _,_,code,left,right,_=c.v;b=code-1;child,sibling=(right,left) if bit(key,b) else (left,right)
            trail.append(varint(b)+Cursor(self.tape,sibling).v[-1]);c.at(child)
        offset,version=c.v[3:5];size=int.from_bytes(self._take('keys',offset,2),'big');other=self._take('keys',offset+2,size)
        data=VALUE.unpack(self._take('values',version,VALUE.size));v=data[-1]
        tip=b'' if other==key else varint(size)+other+b' '+v
        return (v if other==key else None),tip+b''.join(reversed(trail)),(data if other==key else None)

    def window(self,data,lo,hi,latest):
        if data is None:return None
        pstart,hstart,n,value=data
        def at(i):return U64.unpack(self._take('positions',pstart+8*i,8))[0]
        def lower(t):
            a,z=0,n
            while a<z:
                j=(a+z)//2
                if at(j)<t:a=j+1
                else:z=j
            return a
        def perfect(s,w):
            if w&(w-1):
                half=split_size(w);return TreeHash.join(perfect(s,half),perfect(s+half,w-half))
            end=s+w;rank=2*(end-1)-(end-1).bit_count()+w.bit_length()-1
            return self._take('perfect',hstart+32*rank,32)
        def values(a,z):
            return tuple(v[0] for v in U64.iter_unpack(self._take('positions',pstart+a*8,(z-a)*8)))
        return indexed_window(n,lo,hi,latest,lower,at,values,perfect)


def indexed_window(n,lo,hi,latest,lower,at,values,subroot):
    """Build the same original RFC window from offline arrays or an online ordinal index."""
    a=lower(hi if latest else lo)
    z=lower(hi)
    left=max(0,a-1)
    right=min(n,z+1)
    hidden=[]
    ops=bytearray()
    def visit(s,w):
        if s+w<=left or s>=right:
            ops.append(LEFT if s+w<=left else RIGHT)
            hidden.append(subroot(s,w))
        elif w==1:
            ops.append(OPEN)
        else:
            k=split_size(w)
            visit(s,k)
            visit(s+k,w-k)
            ops.append(JOIN)
    visit(0,n)
    return Opening(at(a-1) if a else None,values(a,z),at(z) if z<n else None,tuple(hidden),bytes(ops))


class SourceValues:
    """Ordinary original RFC perfect subtrees, stored once in postorder for arbitrary authenticated raw cuts."""
    def __init__(self,folder,*,existing=False):
        self.files={k:(Path(folder)/('raw.'+k)).open('rb' if existing else 'w+b') for k in ('offsets','perfect')}
        self.raw=(Path(folder)/'raw.frames').open('rb');self.count=0;self.frontier=[]

    def close(self):
        self.raw.close()
        for f in self.files.values():f.close()

    def append(self,offset,d):
        self.files['offsets'].write(U64.pack(offset));i=self.count
        while True:
            self.files['perfect'].write(d)
            if not i&1:break
            d=TreeHash.join(self.frontier.pop(),d);i>>=1
        self.frontier.append(d);self.count+=1

    def root(self):
        if not self.frontier:return EMPTY
        d=self.frontier[-1]
        for z in reversed(self.frontier[:-1]):d=TreeHash.join(z,d)
        return d

    def subroot(self,start,width):
        if width&(width-1):
            k=split_size(width);return TreeHash.join(self.subroot(start,k),self.subroot(start+k,width-k))
        require(width>0 and start%width==0,'unsupported nonaligned perfect raw range')
        end=start+width;rank=2*(end-1)-(end-1).bit_count()+width.bit_length()-1
        value=os.pread(self.files['perfect'].fileno(),32,rank*32)
        require(len(value)==32,'missing archived raw Merkle cell');return value

    def rows(self,position):
        blob=os.pread(self.files['offsets'].fileno(),8,8*position);require(len(blob)==8,'missing original row offset')
        off=U64.unpack(blob)[0];prefix=os.pread(self.raw.fileno(),4,off);require(len(prefix)==4,'truncated original row prefix')
        size=int.from_bytes(prefix,'big');v=os.pread(self.raw.fileno(),size,off+4)
        require(len(v)==size,'truncated raw body');return v


def verify_lookup(root,key,value,proof):
    from io import BytesIO
    from native_reorder_tape import natural,take
    require(valid_name(key) and (value is None or type(value) is bytes and len(value)==32),'invalid VIndex claim')
    r=BytesIO(proof);other=key
    if value is None:
        if not proof:
            require(root==EMPTY,'unproven absence at nonempty VIndex root');return
        other=take(r,natural(r));require(valid_name(other) and other!=key and natural(r)==32,'invalid absence endpoint')
        value=take(r,32)
    h=mpt_leaf(other,value);prior=8193
    while r.tell()<len(proof):
        b=natural(r);sib=take(r,32)
        require(0<=b<prior and b<8192 and bit(other,b)==bit(key,b),'incorrect VIndex branch order or absence route')
        h=mpt_join(b,sib,h) if bit(key,b) else mpt_join(b,h,sib);prior=b
    require(h==root,'VIndex proof does not match the audited old root')
