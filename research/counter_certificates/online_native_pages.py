"""Causal immutable Merkle-page reservations. Each completed release can be opened immediately."""

from collections import Counter,defaultdict
from contextlib import ExitStack
from dataclasses import dataclass,field
import os
from pathlib import Path

from native_history_exits import EXIT,PlacedReader
from native_version_pages import HEADER,LINKS,NOTHING,OUTSIDE,ROW,_locator
from packed_digit_runs import require
from vindex_external_audit import EMPTY,U64,VALUE,bit,mpt_join,mpt_leaf,split,valid_name
from vindex_history import digest
from vindex_prefix_store import write_at


MAGIC=b'VIlive01'


def prefix(key,length):
    q,r=divmod(length,8)
    tail=bytes([key[q] & (255<<(8-r))]) if r else b''
    return key[:q]+tail


@dataclass(slots=True)
class _Node:
    site:tuple
    cluster:tuple
    rep:bytes
    code:int
    children:tuple
    ticket:bytes|None=None
    own:bool=False
    home:int|None=None
    key_ref:int=0
    value_ref:int=0


@dataclass(slots=True)
class _Group:
    slots:dict=field(default_factory=dict)
    rows:int=0
    exits:int=0
    base:int=0
    reserved:int=0
    used:int=0


class LiveReader(PlacedReader):
    magic=MAGIC
    append_only_roots=True


class OnlinePages:
    """A single writer accepts a canonical publisher root and the preimages of its newly reached terms.

    New writes only fill an unused reservation suffix. A release root is appended last. An interrupted
    build keeps earlier published roots readable; replay into a fresh folder to reconstruct writer state.
    """
    magic=MAGIC

    def __init__(self,path,*,physical=4096,logical=2048,interval_bits=3,inverse_slack=3,durable=False):
        safe_snapshot=EXIT.size+(ROW.size+EXIT.size)*((1<<interval_bits)-1) if 0<interval_bits<=16 else 0
        require(safe_snapshot and 2<=inverse_slack and safe_snapshot*inverse_slack<=logical<=physical,
                'address band or slack exceeds the physical page limit')
        self.f={}
        self.files=ExitStack()
        try:
            path=Path(path)
            path.mkdir(exist_ok=True,parents=True)
            for k in ('pages','keys','values','roots'):
                self.f[k]=self.files.enter_context((path/k).open('xb+',buffering=0))
            self.f['roots'].write(HEADER.pack(self.magic,logical,0)+U64.pack(NOTHING))
        except BaseException:
            self.files.close()
            raise
        self.bits=(logical-1).bit_length()
        self.physical,self.logical=physical,logical
        self.band=interval_bits
        self.inverse_slack=inverse_slack
        self.durable=durable
        self.end=0
        self.root=EMPTY
        self.live={}
        self.current={}
        self.groups=defaultdict(_Group)
        self.failed=False
        self.stats=Counter()

    def close(self):
        self.files.close()

    def _reserve(self,pool,live_upper):
        reservation=live_upper*self.inverse_slack
        require(0<reservation<=self.logical,'live address band outgrew its declared cap')
        if self.end%self.physical+reservation>self.physical:
            self.end+=self.physical-self.end%self.physical
        pool.base=self.end
        pool.reserved=reservation
        self.end+=reservation

    def _pin(self,pool,pos):
        return _locator(pool.base,pool.reserved,pos,self.bits)

    def _new(self,root,fetch):
        fresh={}
        previous={}
        visiting=set()
        todo=[(root,None)] if root!=EMPTY else []
        def node(h):
            return fresh[h] if h in fresh else self.live[h]
        while todo:
            h,body=todo.pop()
            if h in self.live or h in fresh:
                continue
            if body is None:
                require(h not in visiting,'cycle in released original node data')
                visiting.add(h)
                body=fetch(h)
                b,a,z=body
                if b is not None:
                    require(type(b) is int and 0<=b<8192 and digest(a) and digest(z) and a!=z,'invalid native branch preimage')
                    todo.extend(((h,body),(z,None),(a,None)))
                    continue
            b,a,z=body
            if b is None:
                require(valid_name(a) and type(z) is bytes and len(z)==VALUE.size and mpt_leaf(a,z[-32:])==h,
                        'invalid live terminal or posting digest')
                text=a+b'\0'
                depth=len(text)*8
                site=0,a
                childs=()
                rep=a
            else:
                left,right=node(a),node(z)
                require(mpt_join(b,a,z)==h and split(left.rep,right.rep)==b and bit(left.rep,b)==0
                        and bit(right.rep,b)==1 and (not left.code or left.code>b+1) and (not right.code or right.code>b+1),
                        'noncanonical live compressed edge')
                rep=left.rep
                text=rep+b'\0'
                depth=b
                site=b+1,prefix(text,b)
                childs=(a,z)
            gdepth=depth-depth%self.band
            cluster=gdepth,prefix(text,gdepth)
            require(site not in previous,'two versions of one site at a release')
            previous[site]=self.current.get(site)
            fresh[h]=_Node(site,cluster,rep,site[0],childs,z if b is None else None)
            visiting.remove(h)
        return fresh,previous

    def _check(self,root,fetch):
        fresh,previous=self._new(root,fetch)
        incoming=Counter()
        wanted=Counter()
        exits=Counter()
        parent={}
        if self.root!=EMPTY:
            incoming[self.root]-=1
        if root!=EMPTY:
            incoming[root]+=1
        for h,row in fresh.items():
            cluster=row.cluster
            old=previous[row.site]
            if old is not None:
                wanted[old]-=1
                prior=self.live[old]
                for ch in prior.children:
                    incoming[ch]-=1
                    if self.live[ch].cluster!=cluster:
                        exits[cluster,ch]-=1
            wanted[h]+=1
            for ch in row.children:
                other=fresh[ch] if ch in fresh else self.live[ch]
                incoming[ch]+=1
                parent[ch]=cluster
                if other.cluster!=cluster:
                    exits[cluster,ch]+=1
        require(incoming==wanted,'the original publication lost, repeated, or resurrected a live site')
        return fresh,previous,exits,parent

    def _publish(self,root,fresh,previous,exits,parent):
        added=defaultdict(dict)
        retired=defaultdict(set)
        for h,row in fresh.items():
            old=previous[row.site]
            if old is not None:
                retired[row.cluster].add((False,old))
            if not row.code:
                if old is None:
                    f=self.f['keys']
                    row.key_ref=f.tell()
                    f.write(len(row.rep).to_bytes(2,'big')+row.rep)
                else:
                    row.key_ref=self.live[old].key_ref
                row.value_ref=self.f['values'].tell()
                self.f['values'].write(row.ticket)
                row.ticket=None
            row.own=h==root or parent[h]==row.cluster
            added[row.cluster][False,h]=None
        for h,c in parent.items():
            if h not in fresh:
                row=self.live[h]
                if c==row.cluster and not row.own:
                    row.own=True
                    retired[c].add((False,h))
                    added[c][False,h]=None
                    self.stats['promotions']+=1
        for (c,h),delta in exits.items():
            require(delta in (-1,0,1),'multiple simultaneous boundary parents')
            if delta>0:
                added[c][True,h]=None
            elif delta<0:
                retired[c].add((True,h))
        for old in previous.values():
            if old is not None:
                del self.live[old]
        self.live.update(fresh)
        self.current.update((row.site,h) for h,row in fresh.items())
        def width(token):
            outside,h=token
            return EXIT.size if outside else LINKS.size+32*int(self.live[h].own)
        stages=[]
        for c in dict.fromkeys((*added,*retired)):
            pool=self.groups[c]
            for token in retired[c]:
                del pool.slots[token]
                if token[0]:
                    pool.exits-=1
                else:
                    pool.rows-=1
            new=tuple(added[c])
            new_bytes=sum(map(width,new))
            for token in new:
                require(token not in pool.slots,'duplicate currently live native material')
                pool.slots[token]=None
                if token[0]:
                    pool.exits+=1
                else:
                    pool.rows+=1
            self.stats['input_bytes']+=new_bytes
            if pool.used+new_bytes>pool.reserved:
                live_upper=pool.rows*ROW.size+pool.exits*EXIT.size
                self._reserve(pool,live_upper)
                pool.used=0
                tokens=tuple(pool.slots)
                self.stats['reservations']+=1
            else:
                tokens=new
            start=pool.used
            for token in tokens:
                pos=pool.used
                pool.slots[token]=pos
                pool.used+=width(token)
                outside,h=token
                if not outside and self.live[h].home is None:
                    self.live[h].home=self._pin(pool,pos)
            require(pool.used<=pool.reserved,'incomplete live reservation')
            if tokens:
                stages.append((pool,start,tokens))
        home=NOTHING if root==EMPTY else self.live[root].home
        self._commit(self._payloads(stages),home)
        self.root=root
        self.stats.update(versions=len(fresh),releases=1)

    def _payloads(self,stages):
        for pool,start,tokens in stages:
            data=bytearray()
            for outside,h in tokens:
                row=self.live[h]
                if outside:
                    data.extend(EXIT.pack(row.home,h))
                    continue
                if row.code:
                    links=[]
                    for ch in row.children:
                        remote=self.live[ch].cluster!=row.cluster
                        links.append(pool.slots[remote,ch] | (OUTSIDE if remote else 0))
                    a,b=links
                else:
                    a,b=row.key_ref,row.value_ref
                data.extend(LINKS.pack(row.code if row.own else row.code|0x8000,a,b))
                if row.own:
                    data.extend(h)
            require(len(data)==pool.used-start,'bad live page suffix')
            self.stats['written_bytes']+=len(data)
            yield pool,start,bytes(data)

    def _commit(self,chunks,home):
        page_file=self.f['pages']
        if os.fstat(page_file.fileno()).st_size<self.end:
            os.ftruncate(page_file.fileno(),self.end)
        for pool,start,data in chunks:
            write_at(page_file.fileno(),pool.base+start,data)
        if self.durable:
            for k in ('pages','keys','values'):
                os.fsync(self.f[k].fileno())
        f=self.f['roots']
        write_at(f.fileno(),os.fstat(f.fileno()).st_size,U64.pack(home))
        if self.durable:
            os.fsync(f.fileno())

    def publish(self,root,fetch):
        require(digest(root) and not self.failed,'invalid or interrupted live page writer')
        checked=self._check(root,fetch)
        try:
            self._publish(root,*checked)
        except BaseException:
            self.failed=True
            raise
