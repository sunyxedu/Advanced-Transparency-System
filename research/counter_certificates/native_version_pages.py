"""Pack and serve original historical Torchwood paths in bounded, seekable multiversion pages."""

from collections import Counter,defaultdict
from contextlib import ExitStack
import os
from pathlib import Path
from struct import Struct

from ct_semantic_index import varint
from historical_native_layout import NativeTopology,page_ranges
from packed_digit_runs import require
from vindex_external_audit import EMPTY,NODE,U64,VALUE,bit,mpt_join,mpt_leaf,valid_name


ROW=Struct('>HQQ32s')
LINKS=Struct('>HQQ')
HEADER=Struct('>8sIQ')
MAGIC=b'VIpage01'
OUTSIDE=1<<63
NOTHING=(1<<64)-1


class Versions:
    """Read a retained pointer DAG, check its native terms, and identify sites of the final tree."""

    def __init__(self,path):
        path=Path(path)
        data=(path/'nodes').read_bytes()
        self.rows=[None,*NODE.iter_unpack(data)]
        roots=[x for x, in U64.iter_unpack((path/'roots').read_bytes())]
        self.roots=roots[::-1]
        require(self.roots and not self.roots[0] and self.roots[-1],'expected a genuine empty and nonempty release')
        keys=(path/'keys').read_bytes()
        self.names={}
        values=(path/'values').read_bytes()
        labels=[0]*len(self.rows)
        index={}
        reps=[]
        for i in range(1,len(self.rows)):
            epoch,_,code,a,b,h=self.rows[i]
            require(0<epoch<len(self.roots),'node version outside original release calendar')
            if code:
                require(0<a<i and 0<b<i,'malformed immutable child references')
                require(mpt_join(code-1,self.rows[a][-1],self.rows[b][-1])==h,'original fork differs')
                rep=reps[labels[a]]
                q,r=divmod(code-1,8)
                partial=bytes([rep[q] & (255<<(8-r))]) if r and q<len(rep) else bytes(int(bool(r)))
                label=code,rep[:q]+partial
            else:
                name=self.names.get(a)
                if name is None:
                    size=int.from_bytes(keys[a:a+2],'big')
                    name=keys[a+2:a+2+size]
                    require(len(name)==size and valid_name(name),'invalid native terminal name')
                    self.names[a]=name
                require(mpt_leaf(name,VALUE.unpack_from(values,b)[-1])==h,'original value and MPT terminal differ')
                rep=name
                label=0,a
            if label not in index:
                index[label]=len(index)
                reps.append(rep)
            labels[i]=index[label]
        current=[self.roots[-1]]
        final=[]
        while current:
            i=current.pop()
            final.append(i)
            _,_,code,a,b,_=self.rows[i]
            if code:
                current.extend((b,a))
        order={labels[node]:i for i,node in enumerate(final)}
        require(len(final)==len(order)==len(index),'a logical site is absent or duplicated in the final tree')
        self.sites=[-1]+[order[j] for j in labels[1:]]
        self.tree=NativeTopology([tuple(self.sites[j] for j in self.rows[i][3:5]) if self.rows[i][2] else ()
                                  for i in final])
        self.arcs=Counter()
        for i,row in enumerate(self.rows[1:],1):
            if row[2]:
                a=self.sites[i]
                for child in row[3:5]:
                    b=self.sites[child]
                    require(a<b<self.tree.end[a],'historical edge does not respect the final tree')
                    self.arcs[a,b]+=1

    def walk(self,epoch,key):
        i=self.roots[epoch]
        path=[]
        while i:
            path.append(i)
            _,_,code,a,b,_=self.rows[i]
            if not code:
                break
            i=b if bit(key,code-1) else a
        return path

    def workload(self,batches):
        visits=Counter()
        for epoch,keys in batches:
            used=set()
            for key in keys:
                path=self.walk(epoch,key)
                used.update(zip(path,path[1:]))
            for a,b in used:
                visits[self.sites[a],self.sites[b]]+=1
        return visits


def layer_partition(tree,budget):
    """Complete bit-depth bands on the final compressed tree, reserving space for boundary hashes."""
    sites=(budget-32)//(ROW.size+32)
    require(sites>=1,'spatial cap below one fork')
    depth=(sites+1).bit_length()-1
    owner=[]
    for i,d in enumerate(tree.depth):
        owner.append(i if d%depth==0 else owner[tree.parent[i]])
    return owner


def _locator(base,size,offset,bits):
    require(size>0 and 0<=offset<size<=1<<bits,'invalid local row address')
    addr=((base<<bits | size-1)<<bits)|offset
    require(addr<OUTSIDE-1,'archive outgrew packed address width')
    return addr


def pack(history,owner,budget,path,*,greedy=False):
    """The disk stream needs no per-page pointer table: links encode base, extent and row offset."""
    path=Path(path)
    path.mkdir(parents=True,exist_ok=True)
    rows,sites=history.rows,history.sites
    bits=(budget-1).bit_length()
    widths=[0]*len(rows)
    groups=defaultdict(lambda:defaultdict(list))
    for i,row in enumerate(rows[1:],1):
        epoch,_,code,a,b,_=row
        g=owner[sites[i]]
        groups[g][epoch].append(i)
        widths[i]=ROW.size+(32*sum(owner[sites[v]]!=g for v in (a,b)) if code else 0)
    home=[NOTHING]*len(rows)
    pages=[]
    base=0
    greedy_bytes=0
    peak_snapshot=0
    for clock in groups.values():
        changes=[clock[t] for t in sorted(clock)]
        born=[]
        dead=[]
        latest={}
        live=0
        for change in changes:
            removed=sum(widths[latest.get(sites[v],0)] for v in change)
            added=sum(widths[v] for v in change)
            dead.append(removed)
            born.append(added)
            live+=added-removed
            peak_snapshot=max(peak_snapshot,live)
            latest.update((sites[v],v) for v in change)
        windows,bill=page_ranges(born,dead,budget,0,greedy=greedy)
        greedy_bytes+=page_ranges(born,dead,budget,0,greedy=True)[1]
        start_byte=base
        latest.clear()
        for first,stop in windows:
            latest.update((sites[v],v) for v in changes[first])
            items=list(latest.values())
            for j in range(first+1,stop):
                items.extend(changes[j])
                latest.update((sites[v],v) for v in changes[j])
            extent=sum(widths[v] for v in items)
            at=0
            for v in items:
                if home[v]==NOTHING:
                    home[v]=_locator(base,extent,at,bits)
                at+=widths[v]
            pages.append((base,extent,items))
            base+=extent
        require(bill==base-start_byte,'temporal plan disagrees with actual copied native rows')
    require(all(x!=NOTHING for x in home[1:]),'missing immutable home address')
    with (path/'pages').open('wb') as out:
        for base,extent,items in pages:
            at=0
            local={}
            for v in items:
                local[v]=at
                at+=widths[v]
            for v in items:
                _,_,code,a,b,h=rows[v]
                if not code:
                    out.write(ROW.pack(0,a,b,h))
                    continue
                links=[]
                hidden=[]
                for child in (a,b):
                    if owner[sites[v]]==owner[sites[child]]:
                        links.append(local[child])
                    else:
                        links.append(OUTSIDE|home[child])
                        hidden.append(rows[child][-1])
                out.write(ROW.pack(code,*links,h)+b''.join(hidden))
            require(out.tell()==base+extent,'encoded native page has incorrect extent')
    with (path/'roots').open('wb') as out:
        out.write(HEADER.pack(MAGIC,budget,len(history.roots)))
        for i in history.roots:
            out.write(U64.pack(home[i]))
    return dict(pages=len(pages),bytes=(path/'pages').stat().st_size,root_index=(path/'roots').stat().st_size,
                compulsory=sum(widths),peak_live_page=peak_snapshot,greedy_bytes=greedy_bytes,clusters=len(groups))


class Reader:
    magic=MAGIC
    exits=False
    placed_hashes=False
    append_only_roots=False

    def __init__(self,path,original_fields,*,physical_block=None):
        self.stack=ExitStack()
        self.stats=Counter()
        self.f={}
        try:
            for k,p in (('pages',path),('roots',path),('keys',original_fields),('values',original_fields)):
                self.f[k]=self.stack.enter_context((Path(p)/k).open('rb',buffering=0))
            magic,self.budget,self.epochs=HEADER.unpack(self.f['roots'].read(HEADER.size))
            if self.append_only_roots:
                require(self.epochs==0,'invalid live directory header')
                self.epochs=(os.fstat(self.f['roots'].fileno()).st_size-HEADER.size)//U64.size
            require(magic==self.magic and self.budget>=ROW.size and self.epochs>0,'invalid page archive')
            self.bits=(self.budget-1).bit_length()
            self.mask=(1<<self.bits)-1
            require(physical_block is None or physical_block>=ROW.size,'invalid disk read granularity')
            self.physical_block=physical_block
            self.file_bytes=os.fstat(self.f['pages'].fileno()).st_size
        except BaseException:
            self.stack.close()
            raise

    def close(self):
        self.stack.close()

    def _take(self,k,offset,size):
        data=os.pread(self.f[k].fileno(),size,offset)
        require(len(data)==size,'truncated native archive')
        self.stats[k+'_bytes']+=size
        self.stats[k+'_calls']+=1
        return data

    def terminal(self,left,right,key,siblings,cache):
        if (left,right) not in cache:
            size=int.from_bytes(self._take('keys',left,2),'big')
            other=self._take('keys',left+2,size)
            data=VALUE.unpack(self._take('values',right,VALUE.size))
            cache[left,right]=other,data
        other,data=cache[left,right]
        value=data[-1]
        found=other==key
        tip=b'' if found else varint(len(other))+other+b' '+value
        return value if found else None,tip+b''.join(reversed(siblings)),data if found else None

    def _locate(self,ptr,cache,physical):
        offset=ptr&self.mask
        size=1+(ptr>>self.bits&self.mask)
        base=ptr>>(2*self.bits)
        minimum=LINKS.size if self.placed_hashes else ROW.size
        require(size<=self.budget and offset+minimum<=size,'invalid native row range')
        if base not in cache:
            width=self.physical_block
            if width is None:
                cache[base]=self._take('pages',base,size)
            else:
                first,last=base//width,(base+size-1)//width
                for j in range(first,last+1):
                    if j not in physical:
                        start=j*width
                        physical[j]=self._take('pages',start,min(width,self.file_bytes-start))
                start=base%width
                cache[base]=b''.join(physical[j] for j in range(first,last+1))[start:start+size]
        page=cache[base]
        require(len(page)==size,'inconsistent immutable page extent')
        return page,offset

    def batch(self,epoch,keys):
        require(0<=epoch<self.epochs and all(map(valid_name,keys)),'invalid historic key query')
        root=U64.unpack(self._take('roots',HEADER.size+epoch*8,8))[0]
        if root==NOTHING:
            return EMPTY,[(None,b'',None) for _ in keys]
        cache={}
        physical={}
        terminals={}
        initial,offset=self._locate(root,cache,physical)
        require(offset+ROW.size<=len(initial) and not (self.placed_hashes and initial[offset]&128),
                'unavailable historic root digest')
        output=[]
        for key in keys:
            page,at=initial,offset
            siblings=[]
            last=-1
            while True:
                code,left,right=LINKS.unpack_from(page,at)
                if self.placed_hashes:
                    code &= 0x7fff
                if not code:
                    output.append(self.terminal(left,right,key,siblings,terminals))
                    break
                b=code-1
                require(last<b<8192,'noncanonical native path')
                last=b
                side=bit(key,b)
                child,sibling=(right,left) if side else (left,right)
                if sibling&OUTSIDE:
                    if self.exits:
                        begin=(sibling^OUTSIDE)+U64.size
                    else:
                        begin=at+ROW.size+(32 if not side and left&OUTSIDE else 0)
                    h=page[begin:begin+32]
                else:
                    if self.placed_hashes:
                        require(not (page[sibling]&128),'local parent child has no digest')
                    h=page[sibling+ROW.size-32:sibling+ROW.size]
                require(len(h)==32,'missing genuine sibling hash')
                siblings.append(varint(b)+h)
                if child&OUTSIDE:
                    ptr=child^OUTSIDE
                    if self.exits:
                        ptr=U64.unpack_from(page,ptr)[0]
                    page,at=self._locate(ptr,cache,physical)
                else:
                    at=child
        if self.physical_block is None:
            blocks=set()
            for base,body in cache.items():
                blocks.update(range(base//self.budget,(base+len(body)-1)//self.budget+1))
            self.stats['aligned_page_blocks']+=len(blocks)
        else:
            self.stats['aligned_page_blocks']+=len(physical)
        self.stats['logical_pages']+=len(cache)
        return initial[offset+ROW.size-32:offset+ROW.size],output
