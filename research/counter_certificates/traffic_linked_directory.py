"""A live head and its cyclic next-name certificate in each arbitrarily routed Merkle leaf."""

from bisect import bisect_left
from hashlib import sha256
from io import BytesIO
from struct import pack

from native_reorder_tape import take
from packed_digit_runs import require
from traffic_aware_archive import Store,Routes
from word_trie_locator import WordTrie


EMPTY=sha256(b'').digest()
MOD=1<<256


def leaf(k,neighbor,h):
    require(type(k) is int and 0<=k<MOD and type(neighbor) is int and 0<=neighbor<MOD and
            type(h) is bytes and len(h)==32,'invalid cyclic posting leaf')
    return sha256(b'\x02'+k.to_bytes(32,'big')+neighbor.to_bytes(32,'big')+h).digest()


def gap(k,after,q):
    if k<after:return k<q<after
    return q>k or q<after


def edits(rows,opened,empty):
    """From checked old tuples and genuine normalized updates derive *all* allowed new tuples."""
    changes={}
    for k,old,new in rows:
        require(type(k) is int and 0<=k<MOD and k not in changes and
                (old is None or type(old) is bytes and len(old)==32) and type(new) is bytes and len(new)==32,
                'noncanonical original changes')
        changes[k]=old,new
    born=sorted(k for k,(old,_) in changes.items() if old is None)
    old_keys=sorted(opened)
    if empty:
        require(not opened and len(born)==len(changes),'new source does not start at an empty directory')
        return {k:(born[(i+1)%len(born)],changes[k][1]) for i,k in enumerate(born)}
    expected={}
    for k,(old,new) in changes.items():
        if old is not None:
            require(k in opened and opened[k][1]==old,'incorrect authenticated earlier posting head')
            expected[k]=opened[k][0],new
    groups={}
    for k in born:
        require(old_keys and k not in opened,'duplicate birth or missing predecessor')
        previous=old_keys[bisect_left(old_keys,k)-1]
        require(gap(previous,opened[previous][0],k),'new name not inside the certified old gap')
        groups.setdefault(previous,[]).append(k)
    require(set(opened)==set(expected)|set(groups),'surplus old posting openings')
    for p,added in groups.items():
        after,h=opened[p];h=expected.get(p,(None,h))[1]
        added.sort(key=lambda k:(k-p)%MOD)
        expected[p]=added[0],h
        for k,nxt in zip(added,[*added[1:],after],strict=True):expected[k]=nxt,changes[k][1]
    return expected


class Publisher:
    """Local routing hints only. The detached checker validates old gaps from the authenticated root."""
    def __init__(self):
        self.roster=WordTrie(256,seed=0)
        self.live={}

    def advance(self,rows):
        old={};born=[]
        for k,h,_ in rows:
            if h is not None:
                require(k in self.live,'wrong original prior');old[k]=self.live[k]
            else:
                loc=self.roster.locate(k);require(loc.found is None,'original source repeats a birth')
                if self.live:
                    pred=loc.pred if loc.pred is not None else self.roster.root.last
                    old[pred.key]=self.live[pred.key]
                born.append(k)
        expected=edits(rows,old,not self.live)
        for k in sorted(born):self.roster.insert(k,k,self.roster.locate(k))
        out=[(k,self.live.get(k),v) for k,v in sorted(expected.items())]
        self.live.update(expected)
        return out


class LinkedStore(Store):
    def leaf(self,key,value):
        self.leaf_requests+=1;entry=key,value
        if entry not in self.leaves:
            self.leaves[entry]=len(self.words);self.words.append((0,key,value))
            self.hashes.append(leaf(key,*value))
        return self.leaves[entry]

    def encode(self,roots,keys,compact,*,pool_heads=False):
        live=set();stack=list(roots)
        while stack:
            v=stack.pop()
            if not v or v in live:continue
            live.add(v);tag,a,b=self.words[v]
            if tag:stack.extend((a,b))
        leaves=sorted(v for v in live if not self.words[v][0]);branches=sorted(live-set(leaves))
        ids={v:i for i,v in enumerate([0,*leaves,*branches])};w=max(1,(len(live).bit_length()+7)//8)
        names={k:i for i,k in enumerate(keys)};kw=max(1,((len(names)-1).bit_length()+7)//8) if compact else 32
        put=lambda k:(names[k] if compact else k).to_bytes(kw,'big')
        require(not pool_heads or compact,'pooled field encoding needs a shared key dictionary')
        mode=2 if pool_heads else int(compact)
        out=bytearray(b'TAlink01'+pack('>QQQBBB',len(leaves),len(branches),len(roots),w,kw,mode))
        if pool_heads:
            pool=sorted({(self.words[i][1],self.words[i][2][1]) for i in leaves})
            value_id={v:j for j,v in enumerate(pool)};vw=max(1,((len(pool)-1).bit_length()+7)//8)
            out.extend(pack('>Q',len(pool)))
            for k,h in pool:out.extend(put(k)+h)
        for v in leaves:
            _,k,(nxt,h)=self.words[v]
            fields=value_id[k,h].to_bytes(vw,'big')+put(nxt) if pool_heads else put(k)+put(nxt)+h
            out.extend(self.hashes[v]+fields)
        for v in branches:
            _,a,b=self.words[v];out.extend(self.hashes[v]+ids[a].to_bytes(w,'big')+ids[b].to_bytes(w,'big'))
        for v in roots:out.extend(ids[v].to_bytes(w,'big'))
        return bytes(out),dict(leaves=len(leaves),branches=len(branches),pointer_bytes=w,key_bytes=kw)


def decode(data,keys):
    r=BytesIO(data);require(take(r,8)==b'TAlink01','invalid linked archive')
    get=lambda n:int.from_bytes(take(r,n),'big')
    n,m,e,w,kw,compact=get(8),get(8),get(8),get(1),get(1),get(1)
    require(compact in (0,1,2) and 0<w<=8 and 0<kw<=(8 if compact else 32) and (compact or kw==32)
            and n+m<=len(data)//32,'invalid linked archive field widths')
    def key():
        j=get(kw)
        if not compact:return j
        require(j<len(keys),'unknown shared route');return keys[j]
    if compact==2:
        nv=get(8);require(nv<=n,'surplus linked head entries');vw=max(1,((nv-1).bit_length()+7)//8)
        values=[(key(),take(r,32)) for _ in range(nv)]
    nodes=[None];hashes=[EMPTY];mass=[0]
    for _ in range(n):
        h=take(r,32)
        if compact==2:
            j=get(vw);require(j<nv,'unbound original linked head');k,v=values[j];nxt=key()
        else:k,nxt=key(),key();v=take(r,32)
        require(h==leaf(k,nxt,v),'false linked leaf')
        nodes.append((0,k,(nxt,v)));hashes.append(h);mass.append(1)
    for _ in range(m):
        h=take(r,32);a,b=get(w),get(w)
        require(0<a<len(nodes) and 0<b<len(nodes) and sha256(b'\1'+hashes[a]+hashes[b]).digest()==h,'false linked fork')
        nodes.append((1,a,b));hashes.append(h);mass.append(mass[a]+mass[b])
    roots=[get(w) for _ in range(e)];require(not r.read(1) and all(i<len(nodes) for i in roots),'wrong linked roots')
    return nodes,hashes,mass,roots


def birth_permutation(births,within):
    epochs={}
    for k,e in births.items():epochs.setdefault(e,[]).append(k)
    out=bytearray(b'TAbirth1')
    for e,group in sorted(epochs.items()):
        ordered=sorted(group);real=sorted(group,key=lambda k:within[k])
        if len(ordered)<=1:continue
        if real==ordered:out.append(0);continue
        ids={k:i for i,k in enumerate(ordered)};w=max(1,((len(ordered)-1).bit_length()+7)//8)
        out.append(1)
        for k in real:out.extend(ids[k].to_bytes(w,'big'))
    return bytes(out)


def routes_with_order(route_tape,permutation=None):
    routes=Routes(route_tape)
    if permutation is None:return routes
    r=BytesIO(permutation);require(take(r,8)==b'TAbirth1','incorrect physical birth permutation')
    epochs={}
    for k,e in routes.born.items():epochs.setdefault(e,[]).append(k)
    offset={}
    for e,c in sorted(epochs.items()):
        group=sorted(c)
        if len(group)>1:
            mode=take(r,1)[0];require(mode in (0,1),'invalid admission-order mode')
            if mode:
                w=max(1,((len(c)-1).bit_length()+7)//8);ids=[int.from_bytes(take(r,w),'big') for _ in c]
                require(sorted(ids)==list(range(len(group))),'incorrect rank permutation');group=[group[j] for j in ids]
        offset.update((k,j) for j,k in enumerate(group))
    require(not r.read(1),'unused birth permutation')
    for i,(codes,head,_,_) in enumerate(routes.plans):
        cold=sorted((routes.born[k],offset[k],k) for k in routes.born if k not in codes)
        routes.plans[i]=codes,head,[e for e,_,_ in cold],{k:j for j,(_,_,k) in enumerate(cold)}
    return routes


class HistoricalOrder:
    def __init__(self,births,horizon):
        self.keys=sorted(births);self.n=1<<max(0,(len(self.keys)-1).bit_length())
        require(max(births.values(),default=0)<=horizon<(1<<64)-1,'invalid predecessor horizon')
        self.never=horizon+1
        self.tree=[self.never]*(2*self.n)
        for i,k in enumerate(self.keys):self.tree[self.n+i]=births[k]
        for i in reversed(range(1,self.n)):self.tree[i]=min(self.tree[2*i],self.tree[2*i+1])

    def before(self,key,at):
        require(0<=at<self.never or not self.keys,'invalid historical date')
        if not self.keys or self.tree[1]>at:return None
        j=self.n+bisect_left(self.keys,key)
        while j>1:
            if j&1 and self.tree[j-1]<=at:j-=1;break
            j//=2
        else:j=1   # The circular predecessor is the greatest available key.
        while j<self.n:
            j*=2
            if self.tree[j+1]<=at:j+=1
        return self.keys[j-self.n]

    def encode(self):
        width=max(1,(self.never.bit_length()+7)//8)
        return b'TAorder1'+pack('>QB',self.n,width)+b''.join(v.to_bytes(width,'big') for v in self.tree[1:self.n])

    @classmethod
    def load(cls,data,births,horizon):
        result=cls(births,horizon)
        require(result.encode()==data,'incorrect historical predecessor accelerator')
        return result


def answer(nodes,hashes,roots,routes,order,e,q):
    if roots[e]==0:return None
    k=q if routes.born.get(q,1<<64)<=e else order.before(q,e)
    path=[];nxt,h=routes.lookup(nodes,roots,e,k,siblings=path)
    return k,nxt,h,[(side,hashes[sibling]) for side,sibling in path]


def read(root,q,proof):
    require(type(q) is int and 0<=q<MOD,'invalid routed lookup')
    if proof is None:
        require(root==EMPTY,'false empty historical directory');return None
    k,nxt,h,path=proof;v=leaf(k,nxt,h)
    for side,sibling in reversed(path):
        require(side in (0,1) and type(sibling) is bytes and len(sibling)==32,'invalid linked membership path')
        v=sha256(b'\1'+(sibling+v if side else v+sibling)).digest()
    require(v==root,'incorrect linked directory root')
    if k==q:return h
    require(gap(k,nxt,q),'unproved original route absence')
    return None
