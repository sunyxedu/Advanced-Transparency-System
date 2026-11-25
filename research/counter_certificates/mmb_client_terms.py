"""Joint old-register and fresh chronological cuts for native forward and double-bag MMBs."""

from hashlib import sha256

from double_mmb_proofs import keccak256
from mmb_clock_tickets import birth,changes,dependencies,fixed,live,lowbit
from packed_digit_runs import require


class Profile:
    def __init__(self,mode):
        require(mode in ('forward','double'),'unsupported MMB root')
        self.mode=mode
        self.double=mode=='double'
        self.calls=0

    def join(self,a,b):
        self.calls+=1
        return keccak256(a+b) if self.double else sha256(a+b).digest()

    def bag(self,a,b):
        if self.double and not (a and b):return a or b
        return self.join(a,b)

    def empty(self):
        return (b'',b'') if self.double else bytes(32)

    def step(self,v,left,right):
        kind,t,w=v
        if not kind:return self.join(left,right)
        if not self.double:return self.join(left,right)
        i=w.bit_length()-1;highest=t.bit_length()-2
        split=(i<highest and (t>>(i+1))&1 and
               (not (t>>i)&1 or (i+2<=highest and not (t>>(i+2))&1)))
        belt,last=left
        return (self.bag(belt,last),right) if split else (belt,self.bag(last,right))

    def root(self,prefix):
        if not self.double:return prefix
        a,b=prefix
        return self.bag(a,b)


def peaks(n):
    size=n+1
    start=0
    result=[]
    for i in reversed(range(size.bit_length()-1)):
        w=1<<(i+((size>>i)&1))
        result.append((0,start,w))
        start+=w
    require(start==n,'invalid original peak geometry')
    return result


def range_cover(a,b):
    out=[]
    while a<b:
        width=1<<((b-a).bit_length()-1)
        if a:
            width=min(width,lowbit(a))
        out.append((0,a,width))
        a+=width
    return out


def refine(a,b,wanted):
    if a==b:return []
    boundaries={a,b}
    for _,start,w in wanted:
        require(a<=start<start+w<=b,'requested fresh word outside declared suffix')
        boundaries.update((start,start+w))
    dates=sorted(boundaries)
    return [v for left,right in zip(dates,dates[1:]) for v in range_cover(left,right)]


def partial(profile,t,w,fetch):
    acc=profile.empty()
    want=t-w
    end=0
    for i,pk in zip(reversed(range(t.bit_length()-1)),peaks(t-1)):
        if pk[1]+pk[2]>want:break
        acc=profile.step((1,t,1<<i),acc,fetch(pk))
        end=pk[1]+pk[2]
    require(end==want,'old summary boundary cuts a chronological peak')
    return acc


class Source:
    def __init__(self,atoms,profile):
        self.profile=profile
        self.tiers=[list(atoms)]
        while len(self.tiers[-1])>=2:
            level=self.tiers[-1]
            self.tiers.append([profile.join(level[i],level[i+1]) for i in range(0,len(level)-1,2)])
        self.summaries={}

    def word(self,v):
        kind,a,s=v
        if not kind:
            require(a%s==0 and a+s<=len(self.tiers[0]),'source requested an unavailable perfect subtree')
            return self.tiers[s.bit_length()-1][a//s]
        if v not in self.summaries:
            self.summaries[v]=partial(self.profile,a,s,self.word)
        return self.summaries[v]

    def root(self,n):
        return self.profile.root(self.word((1,n+1,1)))


def pure_fetch(profile,cache,v):
    if v not in cache:
        _,a,w=v
        require(w>=2,'uncovered opaque source word')
        half=w//2
        cache[v]=profile.join(pure_fetch(profile,cache,(0,a,half)),pure_fetch(profile,cache,(0,a+half,half)))
    return cache[v]


def bootstrap_need(m):
    require(type(m) is int and 0<=m<1<<63,'invalid original MMB date')
    tickets=live(m)
    words=set(peaks(m))
    for _,_,v in tickets:
        k,t,w=v
        if not k:
            words.add(v)
        else:
            for base in peaks(t-1):
                if base[1]+base[2]>t-w:break
                words.add(base)
    return tickets,refine(0,m,words)


def boot_values(profile,m,pin,frontier,words,tickets):
    require(len(frontier)==len(words) and all(type(h) is bytes and len(h)==32 for h in words),
            'malformed old-native attachment')
    cache=dict(zip(frontier,words,strict=True))
    def fetch(v):
        if v[0]==0:return pure_fetch(profile,cache,v)
        return partial(profile,v[1],v[2],fetch)
    require(profile.root(partial(profile,m+1,1,fetch))==pin,'unlicensed native old root')
    return {v:fetch(v) for _,_,v in tickets}


def jump_plan(m,n):
    require(type(m) is int and type(n) is int and 0<=m<n<1<<63,'invalid historical MMB endpoints')
    old,new=changes(m,n)
    permitted={v for _,_,v in old}
    roots={v for _,_,v in new}|{(1,n+1,1)}
    found,wanted=set(),set()
    pending=list(roots)
    while pending:
        v=pending.pop()
        if v in found:continue
        found.add(v)
        if fixed(v):continue
        if birth(v)<=m:
            require(v in permitted,'old value was not authenticated by its scheduled use')
        elif not v[0] and v[1]>=m:
            wanted.add(v)
        else:
            ds=dependencies(v)
            require(ds,'unsupported fresh value')
            pending.extend(ds)
    # Every fresh frontier cell is contained in a requested pure range.
    by_start={}
    for _,a,w in wanted:by_start[a]=max(a+w,by_start.get(a,a))
    hi=m
    for a,b in sorted(by_start.items()):
        require(a<=hi,'fresh range outside the old-root extension')
        hi=max(hi,b)
    require(hi==n,'new atoms do not cover the whole extension')
    return old,new,roots,refine(m,n,wanted),len(found)


def evaluate(profile,m,n,pin,old,roots,frontier,fresh,*,observed=None):
    require(len(fresh)==len(frontier) and all(type(v) is bytes and len(v)==32 for v in fresh),
            'wrong fresh frontier length')
    cache=dict(old)
    cache.update(zip(frontier,fresh,strict=True))
    def visit(v):
        if v not in cache:
            if fixed(v):cache[v]=profile.empty()
            elif birth(v)<=m:raise ValueError('unavailable held source word')
            elif not v[0] and v[1]>=m:pure_fetch(profile,cache,v)
            else:
                a,b=dependencies(v)
                cache[v]=profile.step(v,visit(a),visit(b))
        return cache[v]
    values={v:visit(v) for v in roots}
    require(profile.root(values[(1,n+1,1)])==pin,'inconsistent proposed actual native root')
    if observed is not None:observed.update(cache)
    return values


class CausalSource:
    """Keep arrived original atoms and only the native gates scheduled by this append."""
    def __init__(self,profile):
        self.profile=profile
        self.literals={}
        self.size=0
        self.pins=[profile.root(profile.empty())]

    def word(self,v):
        if fixed(v):return self.profile.empty()
        require(v in self.literals,'the requested native value is not yet available')
        return self.literals[v]

    def append(self,atom):
        from mmb_clock_tickets import events
        require(type(atom) is bytes and len(atom)==32,'a native input digest is required')
        self.size+=1
        for v in events(self.size):
            if v[0]==0 and v[2]==1:
                require(v[1]+1==self.size,'mismatched leaf time')
                self.literals[v]=atom
            else:
                a,b=dependencies(v)
                self.literals[v]=self.profile.step(v,self.word(a),self.word(b))
        self.pins.append(self.profile.root(self.word((1,self.size+1,1))))
        return self.pins[-1]

    def root(self,n):
        return self.pins[n]
