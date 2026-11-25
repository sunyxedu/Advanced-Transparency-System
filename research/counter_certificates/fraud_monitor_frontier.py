"""Finite two-source monitors for the classical child-hash oracle accounting argument."""

from dataclasses import dataclass
from hashlib import sha256
import json

from fraud_catalogue_claim import PAIR,native_preimage
from ordered_catalog_splice import Head,leaf


def hash_bytes(raw):
    return sha256(raw).digest()


def child_hash(address):
    return hash_bytes(PAIR+address)


def build(leaves,oracle):
    nodes={}
    def fill(start,stop):
        if start+1==stop:
            h=leaves[start]
        else:
            mid=(start+stop)//2
            a,b=fill(start,mid),fill(mid,stop)
            h=Head(a.n+b.n,1+max(a.height,b.height),a.lo,b.hi,oracle(a.digest+b.digest))
        nodes[start,stop]=h
        return h
    fill(0,len(leaves))
    return nodes


def proper_headers(nodes):
    return tuple((interval,native_preimage(h)) for interval,h in nodes.items() if h.n>1)


@dataclass
class World:
    candidate: dict
    truth: dict
    oracle: object
    source_roots: tuple


class Example:
    def __init__(self,n):
        self.n=n
        self.true=[]
        self.alternative=[]
        for i in range(n):
            key=b'key-'+i.to_bytes(4,'big')
            # Earlier chronological source contains precisely the even sorted
            # ranks. Its internal pair addresses never mix the two old sources.
            position=i//2+(i%2)*(n//2)
            for domain,table in ((b'true',self.true),(b'replacement',self.alternative)):
                body=hash_bytes(domain+key)
                table.append(leaf(key,position,body).head)
        self.good_pairs=[self.true[j].digest+self.true[j+1].digest for j in range(0,n,2)]
        self.bad_pairs=[]
        for i in range(n):
            j=i-i%2
            pair=[self.true[j].digest,self.true[j+1].digest]
            pair[i%2]=self.alternative[i].digest
            self.bad_pairs.append(b''.join(pair))
        assert len(set(self.good_pairs+self.bad_pairs))==3*n//2
        self.good=self.make_world(None)
        self.bad=[self.make_world(i) for i in range(n)]

    def make_world(self,changed):
        positions=() if changed is None else (changed,) if type(changed) is int else changed
        actual=self.true.copy()
        for p in positions:
            actual[p]=self.alternative[p]
        swap={}
        for j in {p//2 for p in positions}:
            u=self.good_pairs[j]
            v=actual[2*j].digest+actual[2*j+1].digest
            assert u!=v and u not in swap and v not in swap
            swap[u],swap[v]=v,u
        def oracle(address):
            return child_hash(swap.get(address,address))
        roots=tuple(build(part,oracle)[0,self.n//2].digest for part in (self.true[::2],self.true[1::2]))
        return World(build(actual,oracle),build(self.true,oracle),oracle,roots)

    def fixture(self):
        for p,w in enumerate(self.bad):
            assert w.source_roots==self.good.source_roots
            assert proper_headers(w.candidate)==proper_headers(self.good.candidate)
            assert [i for i in range(self.n) if w.candidate[i,i+1]!=self.good.candidate[i,i+1]]==[p]
            for (a,b),h in w.truth.items():
                assert (h.digest!=w.candidate[a,b].digest)==(a<=p<b)

    def measure(self,cached,q,t):
        # The public cache addresses are fixed even in the altered oracle.
        held={i for a,b in cached for i in range(a,b)}
        available=[i for i in range(0,self.n,2) if i not in held]
        pairs=available[:t]
        selected={p for j in pairs for p in (j,j+1)}
        reads=sorted(set(range(self.n))-held-selected)[:q]
        def flags(w):
            if any(w.truth[k].digest!=w.candidate[k].digest for k in cached):
                return True
            if any(w.oracle(self.good_pairs[j//2])!=w.candidate[j,j+2].body for j in pairs):
                return True
            return any(w.candidate[i,i+1].body!=self.true[i].body for i in reads)
        assert not flags(self.good)
        hits=[i for i,w in enumerate(self.bad) if flags(w)]
        assert len(hits)==min(self.n,len(held)+q+2*t)
        return len(hits)

    def adaptive(self,cached,seed):
        def transcript(w):
            out=bytearray(seed+bytes().join(w.source_roots)+bytes().join(w.truth[k].digest for k in cached))
            out.extend(b''.join(h for _,h in proper_headers(w.candidate)))
            probes,reads=[],[]
            for step in range(7):
                coin=hash_bytes(out)
                i=int.from_bytes(coin[:4],'big')%self.n
                if coin[4]%4==0:
                    # Any candidate leaf digest exposed in advice or proofs costs a read.
                    reads.append(i)
                    out.extend(w.candidate[i,i+1].digest)
                else:
                    pick=coin[4]%4
                    address=(self.good_pairs[i//2] if pick==1 else self.bad_pairs[i] if pick==2 else coin+hash_bytes(coin))
                    probes.append(address)
                    out.extend(w.oracle(address))
            return bytes(out),probes,reads
        original,probes,reads=transcript(self.good)
        covered={i for a,b in cached for i in range(a,b)}|set(reads)
        for p in range(self.n):
            if self.good_pairs[p//2] in probes or self.bad_pairs[p] in probes:
                covered.add(p)
        different={p for p,w in enumerate(self.bad) if transcript(w)[0]!=original}
        assert different<=covered
        return len(different)


def check():
    points=cases=faults=adaptive=0
    for n in (4,8,16,32):
        example=Example(n)
        example.fixture()
        caches=[(),((0,2),),((0,n//2),),((0,n//2),(0,2)),((0,n),)]
        if n>=8:
            caches.append(((2,4),(n-4,n-2)))
        for cached in caches:
            for q in range(n+1):
                for t in range(n//2+1):
                    example.measure(cached,q,t)
                    points+=1
            for seed in range(12):
                example.adaptive(cached,seed.to_bytes(2,'big'))
                adaptive+=1
            cases+=1
        faults+=n
    return {'two_source_worlds':faults,'public_cache_families':cases,'exact_budget_points':points,
            'adaptive_transcript_schedules':adaptive}


if __name__=='__main__':
    print(json.dumps(check()))
