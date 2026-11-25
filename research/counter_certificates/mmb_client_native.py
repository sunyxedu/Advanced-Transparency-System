"""Native-only cold and full-peak controls and public original MMB membership refresh."""

from functools import cache

from double_mmb_proofs import children,geometry,path,prefix_plan
from external_prefix_caps import decode,encode
from mmb_client_terms import peaks,refine,pure_fetch
from packed_digit_runs import require


class Native:
    def __init__(self,source):
        self.s=source
        self.h=source.profile

    @cache
    def bare(self,v):
        if v.left is None and v.start%v.size==0:
            return self.s.word((0,v.start,v.size))
        a,b=children(v)
        return self.h.join(self.bare(a),self.bare(b))

    def fbag(self,words):
        v=self.h.empty()
        for w in words:v=self.h.join(v,w)
        return v

    def frontier(self,m,n):
        """Most economical shared literal cut for reconstructing the two exposed native trees."""
        pk,pn=peaks(m),peaks(n)
        if self.h.double:
            old,added=prefix_plan(m,n)
            reuse=(len(old)==1 and old[0]==geometry(m))
            need=[] if reuse else [self.bare(v) for v in old]
            fresh=[self.bare(v) for v in added]
            before={self.bare(v) for v in old}|set(need)
            data={k:v for k,v in zip(old,[self.bare(v) for v in old],strict=True)}
            data.update(zip(added,fresh,strict=True))
            def evaluate(v):
                if v not in data:
                    a,b=children(v)
                    data[v]=self.h.join(evaluate(a),evaluate(b))
                return data[v]
            require(evaluate(geometry(m))==self.s.root(m) and evaluate(geometry(n))==self.s.root(n),
                    'old and new native double cuts disagree')
            return need,fresh,before|set(data.values())|set(fresh)
        j=0
        while j<len(pk) and j<len(pn) and pk[j]==pn[j]:j+=1
        common=self.fbag([self.s.word(v) for v in pk[:j]])
        need=[common] if 0<j<len(pk) else []
        need.extend(self.s.word(v) for v in pk[j:])
        wr=[p for p in pn if p[1]>=m]
        cut=refine(m,n,wr)
        fresh=[self.s.word(v) for v in cut]
        cache={**dict(zip(cut,fresh,strict=True)),**{v:self.s.word(v) for v in pk[j:]}}
        computed={common}|set(need)|set(fresh)
        def finish(trees):
            h=common
            for sub in trees[j:]:
                h=self.h.join(h,pure_fetch(self.h,cache,sub));computed.add(h)
            return h
        require(finish(pk)==self.s.root(m) and finish(pn)==self.s.root(n),'incorrect forward-only cut')
        return need,fresh,computed|set(cache.values())

    def peak_only(self,m,n):
        before,after=peaks(m),peaks(n)
        cover=refine(m,n,[v for v in after if v[1]>=m])
        known={v:self.s.word(v) for v in (*before,*cover)}
        nu=n+1
        field=self.h.empty()
        for j,p in enumerate(after):
            i=len(after)-1-j
            field=self.h.step((1,nu,1<<i),field,pure_fetch(self.h,known,p))
        require(self.h.root(field)==self.s.root(n),'wrong peak-resident original root')
        return cover

    def proof(self,n,i):
        if self.h.double:
            trail=path(n,i)
            return [left for _,_,left in trail],[self.bare(s) for _,s,_ in trail]
        at=peaks(n)
        j=next(j for j,p in enumerate(at) if p[1]<=i<p[1]+p[2])
        _,start,w=at[j]
        directions=[];words=[]
        s=1
        while s<w:
            a=((i//s)^1)*s
            directions.append(bool(i//s&1));words.append(self.s.word((0,a,s)));s*=2
        directions.append(True);words.append(self.fbag([self.s.word(p) for p in at[:j]]))
        for suffix in at[j+1:]:
            directions.append(False);words.append(self.s.word(suffix))
        return directions,words

    def read_path(self,atom,pin,directions,words):
        require(len(directions)==len(words),'incomplete held membership')
        known={atom,pin};cur=atom
        for left,w in zip(directions,words,strict=True):
            cur=self.h.join(w,cur) if left else self.h.join(cur,w)
            known.update((cur,w))
        require(cur==pin,'bad old membership')
        return known


def read_original_membership(profile,n,index,atom,pin,words):
    require(type(n) is int and type(index) is int and 0<=index<n<1<<63 and len(pin)==len(atom)==32,
            'bad native date, ordinal, or offered record')
    if profile.double:
        directions=[left for _,_,left in path(n,index)]
    else:
        pieces=peaks(n)
        j=next(j for j,(_,a,w) in enumerate(pieces) if a<=index<a+w)
        width=pieces[j][2]
        directions=[bool((index>>h)&1) for h in range(width.bit_length()-1)]
        directions.append(True)
        directions.extend(False for _ in pieces[j+1:])
    require(len(words)==len(directions) and all(type(w) is bytes and len(w)==32 for w in words),
            'wrong number of original membership operands')
    known={atom,pin}
    if not profile.double:known.add(bytes(32))
    h=atom
    for left,w in zip(directions,words,strict=True):
        h=profile.join(w,h) if left else profile.join(h,w)
        known.update((w,h))
    require(h==pin,'original membership failed')
    return known


def refresh(words,known):
    order=sorted(known);index={w:i for i,w in enumerate(order)}
    offered=[index[w] if w in index else w for w in words]
    return min((encode([0,b''.join(words)]),encode([1,offered])),key=len)


def recover(packet,known):
    mode,tape=decode(packet)
    if mode==0:
        require(type(tape) is bytes and len(tape)%32==0,'malformed ordinary membership')
        return [tape[i:i+32] for i in range(0,len(tape),32)]
    require(mode==1 and type(tape) is list,'unknown refresh')
    prior=sorted(known);out=[]
    for v in tape:
        if type(v) is int:
            require(0<=v<len(prior),'wrong old witness reference');out.append(prior[v])
        else:
            require(type(v) is bytes and len(v)==32,'malformed new membership digest');out.append(v)
    return out
