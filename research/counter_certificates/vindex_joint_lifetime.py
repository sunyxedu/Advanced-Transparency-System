"""Run native historical map and posting proofs from a single jointly selected reconstruction budget."""

from pathlib import Path

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import split_size
from vindex_dated_storage import _Sections, _packed, _rank, _write
from vindex_external_audit import U64, indexed_window, valid_name
from vindex_lifetime_cache import Reader, _Words


POST = b"VDposts2"
WORDS = b"VDpostw2"


def write_posting_routes(plan, posts, path):
    return _write(path,POST,[plan.identity,len(posts.hashes)],{
        "perfect":_packed(posts.perfect_ids),
        "starts":_packed(posts.suffix_starts),
        "suffix":_packed(posts.suffix_ids),
    })


def write_posting_cache(plan, posts, path, mask):
    return _write(path,WORDS,[plan.identity,len(posts.hashes)],{
        "present":_rank(mask),
        "words":(b"".join(h for h,k in zip(posts.hashes,mask,strict=True) if k),[]),
    })


class JointReader(Reader):
    store_names = ("keys","positions")

    def __init__(self,folder,source,cache,*,mapped=False,meter=True):
        super().__init__(folder,source,cache,mapped=mapped,meter=meter)
        try:
            self.post_routes = _Sections(Path(folder)/"post-routes",(POST,),mapped=mapped,meter=meter)
            self.post_words = _Words(Path(folder)/(cache+"-posts"),(WORDS,),mapped=mapped,meter=meter)
            require(self.post_routes.config==self.post_words.config and self.post_routes.config[0]==self.meta.config[0]
                    and "nonperfect_values" not in self.meta.tables,"inconsistent posting cache or hidden posting fields")
        except BaseException:
            self.close()
            raise
        self.reset()

    def close(self):
        for name in ("post_routes","post_words"):
            if hasattr(self,name):
                getattr(self,name).close()
        super().close()

    def reset(self):
        super().reset()
        self.post_memo = {}
        self.post_full = set()
        self.post_hashes = self.post_blocks = 0
        for name in ("post_routes","post_words"):
            if hasattr(self,name):
                getattr(self,name).reset()

    def reads(self):
        calls,size,pages=super().reads()
        files=(self.post_routes,self.post_words)
        return calls+sum(f.calls for f in files),size+sum(f.bytes for f in files),pages+sum(len(f.pages) for f in files)

    def _position(self,pos,k):
        return U64.unpack(self._take("positions",pos+8*k,8))[0]

    def _posting(self, version, pos, base, count, start, width, *, complete=False):
        require(0<width<=count and 0<=start<=count-width,"posting request outside the original key")
        def read(s,w):
            if w&(w-1):
                require(s+w==count,"nonperfect posting subtree does not end at this key version")
                off=self.post_routes.number("starts",version)+w.bit_count()-2
                i=self.post_routes.number("suffix",off)
            else:
                require(s%w==0,"unaligned original perfect subtree")
                end=s+w
                index=2*(end-1)-(end-1).bit_count()+w.bit_length()-1
                i=self.post_routes.number("perfect",base//32+index)
            if i in self.post_memo and (not complete or i in self.post_full):
                return self.post_memo[i]
            known=self.post_memo.get(i)
            if known is None:
                known=self.post_words.get(i)
            if w>1 and (known is None or complete):
                k=split_size(w)
                left=read(s,k)
                right=read(s+k,w-k)
                if known is None:
                    known=TreeHash.join(left,right)
                    self.post_hashes+=1
                    self.post_blocks+=2
            elif known is None:
                known=TreeHash.leaf(U64.pack(self._position(pos,s)))
                self.post_hashes+=1
                self.post_blocks+=1
            self.post_memo[i]=known
            if complete:
                self.post_full.add(i)
            return known
        return read(start,width)

    def _leaf(self,i,requested=None,*,key_id=None):
        v=i-self.j
        k=self.meta.rank("leaf_sites",v)-1 if key_id is None else key_id
        offset=self.meta.number("name_offsets",k)
        names=self.store["keys"]
        size=int.from_bytes(names.take(offset,2),"big")
        name=names.take(offset+2,size)
        require(valid_name(name),"unavailable original key")
        n=self.meta.number("counts",v)
        pos=self.meta.number("position_starts",k)*8
        base=self.meta.number("perfect_starts",k)*32
        value=self._posting(v,pos,base,n,0,n)
        return name,(pos,base,n,v,value)

    def window(self,ticket,lo,hi,latest):
        if ticket is None:
            return None
        pos,base,n,v,_=ticket
        def at(i):
            return self._position(pos,i)
        def lower(bound):
            a,b=0,n
            while a<b:
                middle=(a+b)//2
                if at(middle)<bound:
                    a=middle+1
                else:
                    b=middle
            return a
        def values(a,b):
            return tuple(x[0] for x in U64.iter_unpack(self._take("positions",pos+8*a,8*(b-a))))
        return indexed_window(n,lo,hi,latest,lower,at,values,lambda s,w:self._posting(v,pos,base,n,s,w))

    def restore(self,epoch):
        root=super().restore(epoch)
        for leaf in self.memo:
            if leaf>=self.j:
                _,(pos,base,n,v,_)=self._leaf(leaf)
                self._posting(v,pos,base,n,0,n,complete=True)
        return root
