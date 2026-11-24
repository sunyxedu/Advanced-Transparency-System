"""A small-calendar control: original Patricia child identities from live leaf extrema and static adjacent LCP."""

from ct_semantic_index import varint
from packed_digit_runs import require
from vindex_dated_storage import Archive as Base,COMMON,Source,_Sections,_packed,_rank,_write
from vindex_external_audit import EMPTY,bit,mpt_leaf,valid_name


MAGIC=b'VDeLCA01'
BLOCK=64


def _final_sites(plan,*,ranges=False):
    d=len(plan.key_offsets)
    bounds=[None]*max(d-1,0)+[(i,i) for i in range(d)]
    order=[None]*max(0,d-1)
    for s in range(d-2,-1,-1):
        stop=plan.branch_starts[s+1] if s+1<d-1 else plan.branch_rows
        left,right=plan.pairs[stop-1]
        a,b=bounds[plan.site_of[left]]
        c,z=bounds[plan.site_of[right]]
        require(b+1==c and order[b] is None,'not the original adjacent-key Patricia layout')
        order[b]=s
        bounds[s]=a,z
    return (order,bounds) if ranges else order


def write(plan,path,*,leaf_hashes=True):
    d=len(plan.key_offsets)
    order=_final_sites(plan)
    depth=[plan.splits[s] for s in order]
    sections={'depth':_packed(depth)}
    # One degree-bounded sub-block scan; large middle block ranges use two table cells.
    minima=[min(range(a,min(len(depth),a+BLOCK)),key=depth.__getitem__) for a in range(0,len(depth),BLOCK)]
    k=0
    while minima:
        sections['rmq'+str(k)]=_packed(minima)
        gap=1<<k
        minima=[min((a,b),key=depth.__getitem__) for a,b in zip(minima,minima[gap:])]
        k+=1
    clock=bytearray(len(plan.site_epochs)*plan.epochs)
    hashes=[]
    for new,s in enumerate((*order,*range(len(order),len(plan.site_epochs)))):
        dates=plan.site_epochs[s]
        base=plan.branch_starts[s] if s<len(order) else plan.branch_rows+plan.leaf_starts[s-len(order)]
        for i,date in enumerate(dates):
            clock[new*plan.epochs+date-1]=1
            if leaf_hashes or s<len(order):
                hashes.append(plan.hashes[base+i])
    sections['clock']=_rank(clock)
    sections['digests']=(b''.join(hashes),[])
    width=max(1,((d+1).bit_length()+7)//8)
    blocks=(d+63)//64
    roots=[0]
    rb=max(1,d.bit_length())
    bitmap=bytearray()
    births=[v[0] for v in plan.site_epochs[len(order):]]
    words=[0]*blocks
    for e in range(1,plan.epochs+1):
        for i,born in enumerate(births):
            if born==e:
                words[i//64]|=1<<(i%64)
        lows=[0]*blocks
        highs=[0]*blocks
        before=after=0
        for i in range(blocks):
            lows[i]=before
            if words[i]:
                before=64*i+words[i].bit_length()
            j=blocks-1-i
            highs[j]=after
            if words[j]:
                after=64*j+(words[j]&-words[j]).bit_length()
        roots.append((after<<rb)|before)
        for i,w in enumerate(words):
            bitmap.extend(w.to_bytes(8,'little')+lows[i].to_bytes(width,'little')+highs[i].to_bytes(width,'little'))
    sections['alive']=(bytes(bitmap),[width])
    sections['extreme']=_packed(roots)
    return _write(path,MAGIC,[plan.identity,leaf_hashes,d,rb],sections)


class Archive(Base):
    def __init__(self,folder,source,*,leaf_hashes=True,mapped=False,meter=True):
        from pathlib import Path
        p=Path(folder)
        self.meta=_Sections(p/'calendar-common',(COMMON,),mapped=mapped,meter=meter)
        self.map=_Sections(p/('calendar'+('' if leaf_hashes else '-derived')),(MAGIC,),mapped=mapped,meter=meter)
        identity,self.j,self.g,self.epochs=self.meta.config
        identity2,stored,self.d,self.rb=self.map.config
        require(identity==identity2 and leaf_hashes==stored,'unrelated dated calendar and native values')
        self.leaf_hashes=leaf_hashes
        self.store={name:Source(Path(source)/name,mapped=mapped,meter=meter) for name in ('keys','positions','perfect')}
        self.hash_calls=self.cut_reads=0

    def _extent(self,e):
        require(type(e) is int and 0<=e<=self.epochs,'unknown VIndex cut')
        self.cut_reads+=1
        v=self.map.number('extreme',e)
        return (v>>self.rb)-1,(v&((1<<self.rb)-1))-1

    def _neighbors(self,epoch,j):
        block,k=divmod(j,64)
        at,_,w=self.map.tables['alive']
        n=8+2*w
        row=self.map.take(at+((epoch-1)*((self.d+63)//64)+block)*n,n)
        bits=int.from_bytes(row[:8],'little')
        low=bits&((1<<(k+1))-1)
        high=bits-low
        a=64*block+low.bit_length()-1 if low else int.from_bytes(row[8:8+w],'little')-1
        b=64*block+(high&-high).bit_length()-1 if high else int.from_bytes(row[8+w:],'little')-1
        return a,b

    def _partial(self,a,b):
        at,_,size,w=self.map.tables['depth']
        require(0<=a<b<=size and b-a<=BLOCK,'invalid original LCP block')
        offset,shift=divmod(a*w,8)
        x=int.from_bytes(self.map.take(at+offset,((b-a)*w+shift+7)//8),'little')>>shift
        mask=(1<<w)-1
        value=x&mask
        index=a
        for i in range(a+1,b):
            x>>=w
            v=x&mask
            if v<value:
                index,value=i,v
        return value,index

    def _pivot(self,a,b):
        first=a//BLOCK
        last=(b-1)//BLOCK
        if first==last:
            return self._partial(a,b)
        best=min(self._partial(a,(first+1)*BLOCK),self._partial(last*BLOCK,b))
        count=last-first-1
        if count:
            log=count.bit_length()-1
            for k in (first+1,last-(1<<log)):
                i=self.map.number('rmq'+str(log),k)
                best=min(best,(self.map.number('depth',i),i))
        return best

    def _version(self,site,e):
        return self.map.rank('clock',site*self.epochs+e-1)-1

    def _node_hash(self,lo,hi,e):
        if lo==hi:
            i=self._version(self.d-1+lo,e)
            if not self.leaf_hashes:
                key,data=self._leaf(i,key_id=lo)
                self.hash_calls+=1
                return mpt_leaf(key,data[-1])
        else:
            _,site=self._pivot(lo,hi)
            i=self._version(site,e)
        return self.map.digest('digests',i)

    def verify_source_links(self,plan):
        """Check the original scope at every actual fork incarnation, including both children."""
        order,spans=_final_sites(plan,ranges=True)
        for site in order:
            lo,hi=spans[site]
            for ordinal,e in enumerate(plan.site_epochs[site],plan.branch_starts[site]):
                first,last=self._extent(e)
                a=self._neighbors(e,lo-1)[1] if lo else first
                b=self._neighbors(e,hi)[0] if hi<self.d-1 else last
                require(lo<=a<b<=hi,'unreachable original subtree at its registered date')
                split,j=self._pivot(a,b)
                require(order[j]==site and split==plan.splits[site] and self._node_hash(a,b,e)==plan.hashes[ordinal],
                        'calendar differs on a native fork incarnation')
                l,r=self._neighbors(e,j)
                x,z=plan.pairs[ordinal]
                require(self._node_hash(a,l,e)==plan.hashes[x] and self._node_hash(r,b,e)==plan.hashes[z],
                        'calendar differs on a genuine native edge')

    def root(self,e):
        lo,hi=self._extent(e)
        return self._node_hash(lo,hi,e) if lo>=0 else EMPTY

    def lookup(self,e,key):
        require(valid_name(key),'invalid original VIndex name')
        lo,hi=self._extent(e)
        if lo<0:
            return None,b'',None
        path=[]
        while lo<hi:
            split,j=self._pivot(lo,hi)
            a,b=self._neighbors(e,j)
            require(lo<=a<=j<b<=hi,'unbound historical left/right leaf boundary')
            if bit(key,split):
                sibling=self._node_hash(lo,a,e)
                lo=b
            else:
                sibling=self._node_hash(b,hi,e)
                hi=a
            path.append(varint(split)+sibling)
        other,data=self._leaf(self._version(self.d-1+lo,e),key,key_id=lo)
        guard=b'' if other==key else varint(len(other))+other+b' '+data[-1]
        return (data[-1] if other==key else None),guard+b''.join(reversed(path)),(data if other==key else None)
