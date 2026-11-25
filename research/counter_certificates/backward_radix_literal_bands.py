"""Exact old-query exposure and literal-cache gates for a bit-reversed region of genuine radix slots."""

from collections import defaultdict

import backward_radix_rows as rd
from packed_digit_runs import require


def reverse(x,bits):
    value=0
    for _ in range(bits):
        value=(value<<1)|(x&1);x>>=1
    return value


def schedule(h,profile=1):
    """Two power-of-two regions: the right one excludes the immovable genesis sentinel."""
    m=1<<h
    return [(j,z,b) for j,(z,b) in enumerate(rd.digit_layout(2*m,profile)) if z+b<=h and b>=2]


def latest(t,slot,height,bits):
    """Latest global step <=t with the selected prefix [slot>>bits]."""
    period=1<<(height-bits)
    residue=reverse((slot>>bits)&(period-1),height-bits)
    return t-(t-residue)%period


def candidate(t,s,h,band):
    j,z,b=band
    row=latest(t,s,h,z+b)
    own=reverse(row% (1<<h),h)
    return row if rd.digit(own,z,b)!=rd.digit(s,z,b) else None


def partition(bands,intervals):
    """Maximal consecutive equivalent columns under the retained native range intervals."""
    last=None;groups=[]
    for j,*_ in bands:
        member=tuple(i for i,(lo,hi) in enumerate(intervals) if lo<=j<hi)
        if member!=last:
            groups.append([]);last=member
        groups[-1].append(j)
    return groups


class Gates:
    """An actual native-hash DAG. Leaf row roots and typed constants are primitive inputs."""
    def __init__(self):
        self.parents={};self.columns=defaultdict(dict);self.tables={};self.refs={}
        self.defaults={rd.ZERO}
        self.pair_sites={}

    def add(self,domain,l,r):
        key=rd.join(domain,l,r)
        a=(domain,l,r)
        require(self.parents.setdefault(key,a)==a,'unexpected SHA-256 collision in gate checker')
        if l in self.defaults and r in self.defaults:self.defaults.add(key)
        return key

    def tree(self,values,domain,offset=0,observe=None):
        n=len(values)
        if n==1:return values[0]
        left=rd.split_at(offset,n,domain)
        a=self.tree(values[:left],domain,offset,observe)
        b=self.tree(values[left:],domain,offset+left,observe)
        result=self.add(domain,a,b)
        if observe:observe(offset,n,result)
        return result

    def install(self,writer,seq):
        row=writer.bank[seq-1];raw=writer.tables[seq-1]
        shape=rd.digit_layout(row.slots,writer.writer.profile);troots=[];ranks=[]
        for j,((z,b),entries) in enumerate(zip(shape,raw,strict=True)):
            ds=[writer.bank[i-1].root if i else rd.ZERO for i in entries]
            sites={}
            root=self.tree(ds,b'RdTab001',observe=lambda a,n,v:sites.__setitem__((a,n),v))
            self.tables[seq,j]=sites;troots.append(root);ranks.append(tuple(entries))
            for c in range(0,1<<b,2):
                l,r=entries[c:c+2]
                if not(l and r):continue
                ls,rs=writer.bank[l-1].slot,writer.bank[r-1].slot
                require((ls^rs).bit_length()-1==z,'ordinary sibling pair belongs to wrong source bit')
                v=sites[c,2];key=(j,ls>>(z+b),c//2)
                require(self.pair_sites.setdefault(v,key)==key,'same ordinary pair at incompatible native sites')
        columnroot=self.tree(troots,b'RdCol001',observe=lambda a,n,v:self.columns[seq].__setitem__((a,n),v))
        require(rd.row_hash(row.seq,row.slot,row.slots,row.body,columnroot)==row.root,'wrong real backward row')
        self.refs[seq]=(shape,ranks,troots,columnroot)

    def required(self,writer,seq,slot):
        needed=set();events={}
        while True:
            row=writer.bank[seq-1]
            shape,tables,roots,columnroot=self.refs[seq]
            if row.slot==slot:break
            j=rd.divergence(shape,slot,row.slot);z,b=shape[j];child=rd.digit(slot,z,b)
            nextseq=tables[j][child]
            require(0<nextseq<seq,'wrong genuine next slot representative')
            ds=[writer.bank[i-1].root if i else rd.ZERO for i in tables[j]]
            needed.update(rd.vector_path(ds,child,b'RdTab001'));needed.update(rd.vector_path(roots,j,b'RdCol001'))
            require(j not in events,'nondecreasing true divergence')
            events[j]=seq;seq=nextseq
        return needed,events

    def fresh(self,outputs,cache):
        seen=set();todo=list(outputs)
        while todo:
            v=todo.pop()
            if v in seen or v in cache or v in self.defaults or v not in self.parents:continue
            seen.add(v);_,l,r=self.parents[v];todo.extend((l,r))
        return seen

    def certificate(self,writer,events,bands,cache):
        """Regular pair gates below genuine divergences that cannot be delivered by a retained ancestor."""
        jset={j for j,_,_ in bands};seen=set()
        for j,seq in events.items():
            if j not in jset:continue
            intervals=[(a,a+n) for (a,n),root in self.columns[seq].items() if root in cache]
            membership=next(g for g in partition(bands,intervals) if j in g)
            shape,tables,_,_=self.refs[seq]
            for level in membership:
                if level>=j:break
                z,b=shape[level];sites=self.tables[seq,level]
                for c in range(0,1<<b,2):
                    left,right=tables[level][c:c+2]
                    if not (left and right):continue
                    ancestor=False
                    for length in (1<<u for u in range(1,b+1)):
                        if sites[c//length*length,length] in cache:
                            ancestor=True;break
                    if not ancestor:
                        node=sites[c,2]
                        require(node not in seen,'same unpaid native pair was charged twice in one old query')
                        seen.add(node)
        return seen
