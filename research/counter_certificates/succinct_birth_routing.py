"""A linear-bit routing transcript for immutable old Patricia roots with monotone key birth.

The independent reader expands the ordinal forest to ordinary RAM arrays and
uses binary search for bit select. The file uses only bit strings and a fixed
number of lengths. Succinct rank/select and ordinal-tree indexes with stronger
CPU bounds are addressed in the complexity analysis.
"""

from array import array
from collections import deque
from struct import Struct


MAGIC=b'SBRTH001'
NAMES=('leaves','pref_right','sizes','forest','fork_closes','groups','birth_base','occupied',
       'count_preferred','count_side','reset_preferred','reset_side','advance_preferred','advance_side')
HEADER=Struct('>8s'+'Q'*len(NAMES))


def check(ok,reason):
    if not ok:raise ValueError(reason)


class Bits:
    def __init__(self,n,data):
        self.n=n;self.data=data;self.prefix=array('Q',[0]);a=0
        for v in data:a+=v.bit_count();self.prefix.append(a)
        check(len(data)==(n+7)//8 and (not n%8 or not data[-1]>>(n%8)),'incorrect bit-vector extent')

    def at(self,i):
        check(0<=i<self.n,'bit outside vector');return self.data[i//8]>>(i%8)&1

    def rank(self,i):
        check(0<=i<=self.n,'rank outside vector');j,k=divmod(i,8)
        return self.prefix[j]+((self.data[j]&((1<<k)-1)).bit_count() if k else 0)

    def select(self,value,k):
        check(k>=0 and value in (0,1),'invalid select');lo=0;hi=len(self.data)
        while lo<hi:
            mid=(lo+hi)//2;pos=min(8*(mid+1),self.n);ones=self.prefix[mid+1]
            if (ones if value else pos-ones)>k:hi=mid
            else:lo=mid+1
        check(lo<len(self.data),'select outside vector');first=8*lo;ones=self.prefix[lo];prior=ones if value else first-ones
        for p in range(first,min(first+8,self.n)):
            if self.at(p)==value:
                if prior==k:return p
                prior+=1
        raise ValueError('invalid packed select')


def unary(counts):
    result=bytearray()
    for n in counts:
        check(n>=0,'unordered temporal difference');result.extend(b'\1'*n);result.append(0)
    return result


def packbits(seq):
    buf=bytearray((len(seq)+7)//8)
    for i,b in enumerate(seq):
        if b:buf[i//8]|=1<<(i%8)
    return bytes(buf)


def total(bits,end):
    # Number of unary 1s in entries with index < end.
    return bits.select(0,end-1)-(end-1) if end else 0


class Forest:
    """Balanced-parenthesis preorder, one extra sentinel root per chain."""
    def __init__(self,seq):
        self.child=[];self.size=[];self.close=[];stack=[]
        for p,bit in enumerate(seq):
            if bit:
                u=len(self.child);self.child.append([]);self.size.append(0);self.close.append(0)
                if stack:self.child[stack[-1]].append(u)
                stack.append(u)
            else:
                check(stack,'premature tree end');u=stack.pop();self.size[u]=len(self.child)-u;self.close[u]=p
        check(not stack,'unclosed ordinal tree')

    def from_right(self,u,f):
        check(1<=f<=len(self.child[u]),'unavailable insertion successor')
        return self.child[u][-f]

    def subtree_size(self,u):return self.size[u]

    def closing(self,u):return self.close[u]


def forest_from(dates):
    # DFS preorder is the original chain order. Ties in activation dates are
    # resolved by increasing chain position, an unobservable sub-epoch order.
    out=bytearray([1]);stack=[]
    for i,t in enumerate(dates):
        while stack and dates[stack[-1]]>t:out.append(0);stack.pop()
        out.append(1);stack.append(i)
    out.extend(bytes(len(stack)+1));return out


def encode(plan):
    """Return (wire, old_version_to_new). The permutation is builder scratch for native payload order."""
    epoch=plan.site_epochs;F=len(plan.branch_starts);S=len(epoch);V=len(plan.site_of);R=len(plan.root_ids)
    starts=[*plan.branch_starts,*(plan.branch_rows+a for a in plan.leaf_starts),V]
    check(len(starts)==S+1 and R>=1,'invalid original plan')
    if not S:
        check(not V and not F and all(p==0 for p in plan.root_ids),'inconsistent empty original state')
        fields={name:bytearray() for name in NAMES};fields['occupied']=bytearray(R)
        return HEADER.pack(MAGIC,*(len(fields[x]) for x in NAMES))+b''.join(packbits(fields[x]) for x in NAMES),[]
    root=plan.site_of[plan.root_ids[-1]-1];check(root>=0 and S==2*F+1,'source must be a full insertion-only Patricia tree')
    children={u:tuple(plan.site_of[i] for i in plan.pairs[starts[u+1]-1]) for u in range(F)}
    birth={};pref={};stack=[(root,False)]
    while stack:
        u,completed=stack.pop()
        if u>=F:birth[u]=epoch[u][0];continue
        l,r=children[u]
        if not completed:stack.extend(((u,True),(l,False),(r,False)));continue
        pref[u]=int(birth[r]<birth[l]);birth[u]=min(birth[l],birth[r]);check(epoch[u][0]==max(birth[l],birth[r]),'fork activation does not match its two side births')
    queue=deque([root]);sites=[];heads=[];nsl=bytearray();isleaf=bytearray();parity=bytearray();act=[]
    while queue:
        u=queue.popleft();h=len(sites);heads.append(h);ts=[]
        while u<F:
            sites.append(u);isleaf.append(0);parity.append(pref[u]);act.append(epoch[u][0]);ts.append(epoch[u][0]);queue.append(children[u][1-pref[u]]);u=children[u][pref[u]]
        sites.append(u);act.append(epoch[u][0]);isleaf.append(1);nsl.extend(forest_from(ts))
    check(len(sites)==S and len(set(sites))==S and len(heads)==F+1,'incorrect chain partition')
    forest=Forest(nsl);forks=[u for u in range(S) if not isleaf[u]];leaves=[u for u in range(S) if isleaf[u]]
    physical=[*forks,*leaves];size=[len(epoch[sites[u]]) for u in physical];new_start={};ids=[0]*V;nextrow=0
    for u,n in zip(physical,size,strict=True):
        new_start[u]=nextrow
        for j in range(n):ids[starts[sites[u]]+j]=nextrow+j
        nextrow+=n
    check(nextrow==V,'missing native version')
    # Consecutive fork closures with the same following chain position have
    # decreasing initial ranks in its successor's history.
    fork_closes=bytearray(len(nsl));groups=bytearray();base_gaps=[];last_c=None
    clock_at=[None]*len(nsl)
    for u in forks:clock_at[forest.close[u+1]]=u
    for pos,u in enumerate(clock_at):
        if u is None:continue
        fork_closes[pos]=1;c=u+forest.size[u+1];series=epoch[sites[c]]
        new=c!=last_c;groups.append(new);prev=len(series) if new else b;b=prev
        while b and series[b-1]>act[u]:b-=1
        check(b>0,'successor is not live at insertion')
        base_gaps.append(prev-b);last_c=c
    invtime={}
    for x,sequence in enumerate(forest.child):
        invtime[x]=[act[v-1] for v in reversed(sequence)]
        check(all(a<=b for a,b in zip(invtime[x],invtime[x][1:])),'incorrect activation tree')
    adds=[[],[]];resets=[bytearray(),bytearray()];inc=[bytearray(),bytearray()]
    occupied=bytearray(bool(v) for v in plan.root_ids)
    def emit(xs,dates,at):
        seen=[0,0];old=[None,None]
        for j,t in enumerate(dates):
            vals=at(j)
            for s,x in enumerate(xs):
                c=seen[s]
                if x is not None:
                    sequence=invtime[x]
                    while c<len(sequence) and sequence[c]<=t:c+=1
                adds[s].append(c-seen[s]);seen[s]=c
                item=vals[s]
                reset=item is not None and (old[s] is None or item[0]!=old[s][0]);resets[s].append(reset)
                delta=0 if reset or item is None else item[1]-old[s][1]
                check(delta in (0,1),'skipped a true child version');inc[s].append(delta);old[s]=item
    def ref(i):return plan.site_of[i],i-starts[plan.site_of[i]]
    emit((heads[0],None),range(R),lambda j:(ref(plan.root_ids[j]-1) if plan.root_ids[j] else None,None))
    for fi,u in enumerate(forks):
        o=sites[u];pr=pref[o]
        def at(j):
            pair=plan.pairs[starts[o]+j];return ref(pair[pr]),ref(pair[1-pr])
        emit((u+1,heads[1+fi]),epoch[o],at)
    fields=(isleaf,parity,unary(size),nsl,fork_closes,groups,unary(base_gaps),occupied,unary(adds[0]),unary(adds[1]),resets[0],resets[1],inc[0],inc[1])
    check(sum(adds[0])+sum(adds[1])==F,'an activation was omitted or counted more than once')
    check(sum(base_gaps)<=V,'initial child ranks exceed the sum of child histories')
    wire=HEADER.pack(MAGIC,*(len(x) for x in fields))+b''.join(packbits(x) for x in fields)
    return wire,ids


class Router:
    def __init__(self,wire):
        magic,*length=HEADER.unpack_from(wire);check(magic==MAGIC,'invalid history topology wire');pos=HEADER.size
        self.v={}
        for name,n in zip(NAMES,length,strict=True):
            size=(n+7)//8;self.v[name]=Bits(n,wire[pos:pos+size]);pos+=size
        check(pos==len(wire),'trailing topology bytes');self.F=self.v['pref_right'].n;self.R=self.v['occupied'].n;f=self.v['forest']
        self.forest=Forest(f.at(i) for i in range(f.n))

    def bounds(self,u):
        terminals=self.v['leaves'];k=terminals.rank(u);site=self.F+k if terminals.at(u) else u-k
        sizes=self.v['sizes'];return total(sizes,site),total(sizes,site+1)

    def head(self,chain):return 0 if not chain else self.v['leaves'].select(1,chain-1)+1

    def slot(self,u,rank,side):
        v=self.v;root=u is None
        if root:x=0;first=0;offset=rank;chain=0;sentinel=True
        else:
            fi=u-v['leaves'].rank(u);first=self.R+self.bounds(u)[0];offset=first+rank
            sentinel=side==1;chain=fi+1 if sentinel else v['leaves'].rank(u);x=self.head(chain) if sentinel else u+1
        prefix=v['count_side' if side else 'count_preferred'];f=total(prefix,offset+1)-total(prefix,first)
        check(f>=0,'invalid successor rank')
        if f:child=self.forest.from_right(x,f)-1
        elif sentinel:child=v['leaves'].select(1,chain)
        else:child=u+self.forest.subtree_size(x)
        lo,hi=self.bounds(child);base=0
        if not f and not sentinel:
            z=v['fork_closes'].rank(self.forest.closing(x));g=v['groups'].rank(z+1)-1;a=v['groups'].select(1,g)
            delta=total(v['birth_base'],z+1)-total(v['birth_base'],a);base=hi-lo-delta-1
        resets=v['reset_side' if side else 'reset_preferred'];adv=v['advance_side' if side else 'advance_preferred'];s=resets.select(1,resets.rank(offset+1)-1)
        k=base+adv.rank(offset+1)-adv.rank(s+1);check(first<=s<=offset and 0<=k<hi-lo,'incorrect ordinal inside old child')
        return lo+k

    def root(self,epoch):
        return self.slot(None,epoch,0) if self.v['occupied'].at(epoch) else None

    def children(self,row):
        sizes=self.v['sizes'];check(row>=0,'invalid old fork version')
        # Unary encodes ones per version followed by one zero per site.
        site=sizes.select(1,row)-row;check(site<self.F,'not a native fork row');u=self.v['leaves'].select(0,site)
        lo,_=self.bounds(u);rank=row-lo;a=self.slot(u,rank,0);b=self.slot(u,rank,1)
        return (b,a) if self.v['pref_right'].at(site) else (a,b)
