"""Original binary multiproofs with leaf-side information and untrusted historical check words."""

from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass

from native_sibling_syndromes import moments,project,restore,xor
from packed_digit_runs import require
from vindex_history import digest


@dataclass(frozen=True,slots=True)
class Stage:
    size:int
    parents:tuple
    hidden:tuple
    erased:tuple
    coded:bool
    sketch:object=None
    steps:tuple|None=None


class Policy:
    def __init__(self,height,missing,edits,*,mode='hybrid',sketches=None):
        require(type(height) is int and 0<=height<=63 and 0<=missing<1<<height and edits>0 and
                mode in ('hybrid','coded','literal','leaves'),'invalid native proof archival policy')
        self.height=height
        self.size=1<<height
        self.missing=missing
        self.edits=edits
        self.mode=mode
        self.sketches=sketches or {}
        self.kinds=['leaves']
        self.widths=[0]
        for j in range(1,height):
            n=self.size>>j
            r=missing>>j
            sketch=self.sketches.get(j)
            require(sketch is None or r and sketch.n==n,'incorrect registered sparse layout')
            price=r+(sketch.rows if sketch is not None else 0)
            coded=mode in ('hybrid','coded') and (n<=65536 or not r) and (mode=='coded' or price<min(edits,n))
            self.kinds.append('checks' if coded else 'leaves' if mode=='leaves' else 'literal')
            self.widths.append(r if coded else 0)

    def calendar(self,selected):
        require(selected and all(type(v) is int and 0<=v<self.size for v in selected)
                and all(a<b for a,b in zip(selected,selected[1:])),'noncanonical selected map positions')
        active=tuple(selected)
        result=[]
        for j in range(self.height):
            n=self.size>>j
            sites=set(active)
            hidden=tuple(sorted(v^1 for v in active if (v^1) not in sites))
            parents=tuple(sorted({v>>1 for v in active}))
            coded=bool(hidden) and self.kinds[j]=='checks' and n-len(active)<=self.widths[j]
            erased=tuple(i for i in range(n) if i not in sites) if coded else ()
            sketch=self.sketches.get(j) if coded and len(erased)>1 else None
            steps=None if sketch is None else sketch.schedule(erased,hidden)
            result.append(Stage(n,parents,hidden,erased,coded,sketch,None if steps is None else tuple(steps)))
            active=parents
        return result


class History:
    """Archive portion. Primitive old leaf labels are supplied separately and charged to the caller."""
    def __init__(self,policy):
        self.policy=policy
        self.literal=[{} for _ in range(policy.height)]
        self.checks=[[] for _ in range(policy.height)]
        self.xors=[[] for _ in range(policy.height)]
        self.epoch=-1
        self.stats=Counter()

    def put(self,j,epoch,indices,old,changed):
        kind=self.policy.kinds[j]
        if kind=='literal':
            for pos,word in zip(indices,changed,strict=True):
                dates,values=self.literal[j].setdefault(pos,([],[]))
                dates.append(epoch)
                values.append(word)
            self.stats['literal_words']+=len(changed)
        elif kind=='checks':
            r=self.policy.widths[j]
            last=self.checks[j][-1] if epoch else (bytes(32),)*r
            if r and indices:
                delta=[xor(a,b) for a,b in zip(old,changed,strict=True)]
                adjustment=moments(indices,delta,r)
                last=tuple(xor(a,b) for a,b in zip(last,adjustment,strict=True))
                self.stats['publisher_vector_terms']+=r*len(changed)
            self.checks[j].append(last)
            self.stats['coded_words']+=r
            sketch=self.policy.sketches.get(j)
            if sketch is not None:
                extra=self.xors[j][-1] if epoch else (bytes(32),)*sketch.rows
                if indices:
                    update=sketch.sums(indices,delta)
                    extra=tuple(xor(a,b) for a,b in zip(extra,update,strict=True))
                self.xors[j].append(extra)
                self.stats['sparse_words']+=len(extra)

    def prove(self,epoch,plan,old_leaf,join):
        require(0<=epoch<=self.epoch and len(plan)==self.policy.height,'unknown old release')
        data=[]
        hashes=0
        def actual(j,i):
            nonlocal hashes
            if not j:
                v=old_leaf(i)
                require(digest(v),'bad source leaf')
                return v
            if self.policy.kinds[j]=='literal':
                dates,values=self.literal[j][i]
                at=bisect_right(dates,epoch)-1
                require(at>=0,'missing original version')
                return values[at]
            left=actual(j-1,2*i)
            right=actual(j-1,2*i+1)
            hashes+=1
            return join(j,i,left,right)
        for j,s in enumerate(plan):
            if s.steps is not None:
                data.extend(s.sketch.masked(s.steps,s.hidden,self.xors[j][epoch]))
            elif s.coded:
                data.extend(project(s.size,s.erased,s.hidden,self.checks[j][epoch]))
            else:
                data.extend(actual(j,i) for i in s.hidden)
        return b''.join(data),hashes


class Publisher:
    """Only the current publisher holds live inner values. A history proof cannot consult them."""
    def __init__(self,policy,leaves,join):
        require(len(leaves)==policy.size and all(map(digest,leaves)),'invalid complete original map')
        self.history=History(policy)
        self.policy=policy
        self.join=join
        self.live=[list(leaves)]
        self.hashes=0
        for j in range(1,policy.height+1):
            prior=self.live[-1]
            layer=[join(j,i,prior[2*i],prior[2*i+1]) for i in range(len(prior)//2)]
            self.live.append(layer)
            self.hashes+=len(layer)
            if j<policy.height:
                self.history.put(j,0,range(len(layer)),[bytes(32)]*len(layer),layer)
        self.history.epoch=0

    @property
    def root(self):
        return self.live[-1][0]

    def publish(self,changes):
        require(all(type(i) is int and 0<=i<self.policy.size and digest(v) for i,v in changes.items()),
                'out-of-range updated original leaf')
        epoch=self.history.epoch+1
        active=[]
        for i,v in changes.items():
            if self.live[0][i]!=v:
                self.live[0][i]=v
                active.append(i)
        for j in range(1,self.policy.height+1):
            active=sorted({v>>1 for v in active})
            lower=self.live[j-1]
            layer=self.live[j]
            fresh=[self.join(j,i,lower[i*2],lower[i*2+1]) for i in active]
            self.hashes+=len(active)
            if j<self.policy.height:
                self.history.put(j,epoch,active,[layer[i] for i in active],fresh)
            for i,new in zip(active,fresh,strict=True):
                layer[i]=new
        self.history.epoch=epoch
        return self.root


def verify(policy,root,leaves,packet,join,*,collect=False):
    """Return the genuine native proof words when requested; the original signed root binds the answers."""
    selected=sorted(leaves)
    plan=policy.calendar(selected)
    return verify_plan(root,leaves,plan,packet,join,collect=collect)


def verify_plan(root,leaves,plan,packet,join,*,collect=False):
    require(digest(root) and all(map(digest,leaves.values())) and type(packet) is bytes
            and len(packet)==32*sum(len(s.hidden) for s in plan),'wrong native digest or proof extent')
    current=dict(leaves)
    start=0
    checked=Counter()
    sides=[] if collect else None
    for j,s in enumerate(plan):
        end=start+32*len(s.hidden)
        words=[packet[p:p+32] for p in range(start,end,32)]
        start=end
        if s.steps is not None:
            known=s.sketch.sums(current.keys(),current.values())
            masked=s.sketch.masked(s.steps,s.hidden,known)
            decoded={i:xor(a,b) for i,a,b in zip(s.hidden,words,masked,strict=True)}
            checked['sparse_siblings']+=len(decoded)
        elif s.coded:
            decoded=restore(s.size,current,s.erased,s.hidden,words)
            checked['coded_siblings']+=len(decoded)
        else:
            decoded=dict(zip(s.hidden,words,strict=True))
        if collect:
            sides.extend(decoded[i] for i in s.hidden)
        current.update(decoded)
        current={p:join(j+1,p,current[2*p],current[2*p+1]) for p in s.parents}
        checked['native_joins']+=len(current)
    require(current=={0:root},'reconstructed native root differs from the held original')
    return checked,b''.join(sides) if collect else None
