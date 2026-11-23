"""Traffic-aware binary layouts of Mizrahi, Koren, Rottenstreich and Cassuto (ToN 2024)."""

from bisect import bisect_left
from collections import Counter
from fractions import Fraction
from heapq import heapify,heappop,heappush


def _tree(a,b):return (a,b)


def _huffman(entries):
    """Each entry has (positive integer weight, least key, disjoint binary subtree)."""
    heap=list(entries);heapify(heap)
    if not heap:return None
    while len(heap)>1:
        x,k,a=heappop(heap);y,j,b=heappop(heap)
        heappush(heap,(x+y,min(k,j),_tree(a,b)))
    return heap[0][2]


def _subtree(members,weights):
    return _huffman([(weights[k],k,k) for k in members])


def pair_tree(accounts,edges,alpha=Fraction(0)):
    """Published Algorithm 4, using Def. 8 p_i = incident probability / 2."""
    keys=sorted(accounts);weights=Counter();available=set(keys);forest=[]
    for (a,b),w in edges.items():weights[a]+=w;weights[b]+=w
    for (a,b),w in sorted(edges.items(),key=lambda q:(-q[1],q[0])):
        if a not in available or b not in available:continue
        if 2*w*alpha.denominator<=alpha.numerator*max(weights[a],weights[b]):continue
        available.difference_update((a,b));forest.append((weights[a]+weights[b],min(a,b),_tree(a,b)))
    forest.extend((max(1,weights[k]),k,k) for k in available)
    return _huffman(forest)


def heaviest_tree(traffic,ties='lex'):
    """Published Algorithm 7 at zero threshold. Frequencies are counts of transactions containing each key."""
    weights=Counter()
    for members,freq in traffic.items():
        for k in members:weights[k]+=freq
    remaining=set(weights);forest=[]
    ordered=list(traffic.items())
    if ties in ('lex','reverse'):ordered.sort(key=lambda v:v[0],reverse=ties=='reverse')
    elif ties!='first':raise ValueError('unknown transaction tie policy')
    for members,_ in sorted(ordered,key=lambda v:-v[1]):
        actual=[k for k in members if k in remaining]
        if not actual:continue
        remaining.difference_update(actual)
        forest.append((sum(weights[k] for k in actual),min(actual),_subtree(actual,weights)))
    return _huffman(forest)


def weight_balance(order,weights):
    """Algorithm 5, including the legal nonempty-child and deterministic leftmost tie rules."""
    prefix=[0]
    for k in order:prefix.append(prefix[-1]+weights[k])
    def build(a,b):
        if b-a==1:return order[a]
        twice=prefix[a]+prefix[b]
        j=bisect_left(prefix,(twice+1)//2,a+1,b)
        j=min((v for v in (j-1,j) if a<v<b),key=lambda v:(abs(2*prefix[v]-twice),v))
        return _tree(build(a,j),build(j,b))
    return build(0,len(order)) if order else None


def flatten(shape):
    if shape is None:return ()
    acc=[];stack=[shape]
    while stack:
        v=stack.pop()
        if type(v) is int:acc.append(v)
        else:stack.extend((v[1],v[0]))
    return tuple(acc)


def codes(shape):
    result={}
    def visit(v,path):
        if type(v) is int:result[v]=path
        else:visit(v[0],path+'0');visit(v[1],path+'1')
    if shape is not None:visit(shape,'')
    return result


def paper_score(shape,transaction):
    code=codes(shape);edges={s[:j] for k in transaction for s in [code[k]] for j in range(1,len(s)+1)}
    return len(edges)


class Training:
    def __init__(self,history):
        self.traffic=Counter(tuple(sorted(ks)) for ks in history if ks)
        self.weights=Counter()
        for batch,count in self.traffic.items():
            for k in batch:self.weights[k]+=count
        self.names=sorted(self.weights)
        self.pairs=None

    def _pair_matrix(self):
        """Explicit clique-incidence control for batches with >2 accounts, in sparse integer arithmetic."""
        if self.pairs is not None:return self.pairs
        import numpy as np
        from scipy.sparse import csr_matrix
        lookup={k:i for i,k in enumerate(self.names)}
        rows=[];cols=[];weights=[]
        for i,(batch,count) in enumerate(self.traffic.items()):
            weights.append(count)
            for k in batch:rows.append(i);cols.append(lookup[k])
        x=csr_matrix((np.ones(len(rows),dtype=np.int32),(rows,cols)),shape=(len(weights),len(self.names)))
        self.pairs=(x.T@x.multiply(np.asarray(weights,dtype=np.int32)[:,None])).tocsr()
        self.pairs.setdiag(0);self.pairs.eliminate_zeros()
        return self.pairs

    def pairs_first(self,alpha):
        import numpy as np
        from scipy.sparse import triu
        adj=self._pair_matrix();upper=triu(adj,k=1,format='coo')
        weights=np.asarray(adj.sum(axis=1)).ravel().astype(np.int64)
        order=np.lexsort((upper.col,upper.row,-upper.data))
        taken=bytearray(len(self.names));forest=[]
        for j in order:
            a,b=int(upper.row[j]),int(upper.col[j]);w=int(upper.data[j])
            if taken[a] or taken[b] or 2*w*alpha.denominator<=alpha.numerator*max(weights[a],weights[b]):continue
            ka,kb=self.names[a],self.names[b];taken[a]=taken[b]=1
            forest.append((int(weights[a]+weights[b]),ka,_tree(ka,kb)))
        for i,k in enumerate(self.names):
            if not taken[i]:forest.append((int(weights[i]) or self.weights[k],k,k))
        return _huffman(forest)

    def best_first(self):
        """Etemad–Mahmoody–Evans (2018), using one keyword per release and true incident file sets."""
        signatures=dict.fromkeys(self.names,0);offset=0
        for keys,count in self.traffic.items():
            dates=((1<<count)-1)<<offset;offset+=count
            for k in keys:signatures[k]|=dates
        groups={}
        for k,mask in signatures.items():groups.setdefault(mask,[]).append(k)
        masks=list(groups);shapes=[_subtree(keys,{k:1 for k in keys}) for keys in groups.values()]
        if not masks:return None
        # An identical-signature pair costs |m| and can never be involved in a cheaper
        # pair. Resolve equal-cost ties in favor of these duplicate pairs first. They
        # therefore commute with all prior, strictly cheaper, unrelated merges.
        active=set(range(len(masks)))
        heap=[((masks[a]|masks[b]).bit_count(),a,b) for b in range(len(masks)) for a in range(b)]
        heapify(heap)
        while len(active)>1:
            _,a,b=heappop(heap)
            if a not in active or b not in active:continue
            active.remove(a);active.remove(b);j=len(masks)
            masks.append(masks[a]|masks[b]);shapes.append(_tree(shapes[a],shapes[b]))
            for i in active:heappush(heap,((masks[i]|masks[j]).bit_count(),i,j))
            active.add(j)
        return shapes[active.pop()]

    def partition(self,passes=2):
        """Algorithm 3, recursive balanced Kernighan–Lin bisection with exact highest-gain pairs."""
        import numpy as np
        adjacency=self._pair_matrix()
        def bisect(ids):
            n=len(ids)
            if n==1:return self.names[ids[0]]
            if n==2:return _tree(self.names[ids[0]],self.names[ids[1]])
            # The odd singleton is retained on the larger side throughout each exchange pass.
            matrix=adjacency[ids][:,ids].toarray()
            side=np.zeros(n,dtype=bool);side[n//2:]=True
            total=matrix.sum(axis=1,dtype=np.int64)
            for _ in range(passes):
                a=np.flatnonzero(~side);b=np.flatnonzero(side)
                inside=matrix[:,b].sum(axis=1,dtype=np.int64)
                gain=np.where(side,total-2*inside,2*inside-total);changes=[];cum=0;best=0;until=0
                for _ in range(min(len(a),len(b))):
                    first=a[np.argsort(-gain[a],kind='stable')]
                    ceiling=int(gain[b].max());winner=None;pick_a=pick_b=0
                    for v in first:
                        if winner is not None and gain[v]+ceiling<=winner:break
                        scores=gain[v]+gain[b]-2*matrix[v,b]
                        j=int(np.argmax(scores));score=int(scores[j])
                        if winner is None or score>winner:
                            winner=score;pick_a=int(v);pick_b=int(b[j])
                    changes.append((pick_a,pick_b));cum+=winner
                    if cum>best:best=cum;until=len(changes)
                    a=a[a!=pick_a];b=b[b!=pick_b]
                    gain[a]+=2*(matrix[pick_a,a]-matrix[pick_b,a])
                    gain[b]+=2*(matrix[pick_b,b]-matrix[pick_a,b])
                if not until:break
                for v,u in changes[:until]:side[v]=True;side[u]=False
            return _tree(bisect(ids[~side]),bisect(ids[side]))
        return bisect(np.arange(len(self.names))) if self.names else None

    def shape(self,method,*,alpha=Fraction(1,5),kl_passes=2,ties='lex'):
        if method=='heaviest':return heaviest_tree(self.traffic,ties)
        if method=='best-first':return self.best_first()
        if method=='huffman':return _subtree(self.names,self.weights)
        if method=='pairs':return self.pairs_first(alpha)
        if method in ('partition','partition-balance'):
            tree=self.partition(kl_passes)
            return tree if method=='partition' else weight_balance(flatten(tree),self.weights)
        raise ValueError('unknown traffic-aware encoding')
