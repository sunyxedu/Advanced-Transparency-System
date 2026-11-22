"""Exact finite-state replay scheduling on native chronology, parameterized by the number of present routes."""

from collections import defaultdict
from heapq import merge

from extended_successor import key_code
from rank_page_cover import split_size


def improve(table,key,price,trace):
    old=table.get(key)
    if old is None or price<old[0]:table[key]=(price,trace)


def terminal_choices(instance,keys,hash_price):
    """Price all optional terminal subsets using one traversal of their native paths and a subset-sum transform."""
    ix=instance.index;K=len(keys);masks=1<<K;all_bits=masks-1
    gaps=set(instance.absence.values());atoms={ix.head_id.get(k,0):[True,0] for k in gaps}
    new_points=0
    for i,k in enumerate(keys):
        head=ix.head_id[k]
        if head not in atoms:new_points|=1<<i
        atoms.setdefault(head,[False,0])[1]|=1<<i
    ids=sorted(atoms);cursor=0;base_internal=0;counts=[0]*masks
    def walk(start,n):
        nonlocal cursor,base_internal
        if cursor==len(ids) or ids[cursor]>=start+n:return False,0
        if n==1:
            assert ids[cursor]==start;cursor+=1
            return atoms[start]
        m=split_size(n);a,x=walk(start,m);b,y=walk(start+m,n-m)
        if a or b:base_internal+=1
        else:counts[x|y]+=1
        return a or b,x|y
    walk(0,len(ix.names)+1);assert cursor==len(ids)
    optional=sum(counts)
    for i in range(K):
        bit=1<<i
        for mask in range(masks):
            if mask&bit:counts[mask]+=counts[mask^bit]
    base_price=sum(instance.gap_row_cost(k) for k in gaps)
    fee=[2*instance.w+32+1+instance.w+len(key_code(ix.next[k],instance.names))-
         (instance.gap_row_cost(k) if k in gaps else 0) for k in keys]
    incremental=[0]*masks;best=[]
    for mask in range(masks):
        if mask:
            bit=mask&-mask;incremental[mask]=incremental[mask^bit]+fee[bit.bit_length()-1]
        points=len(gaps)+(mask&new_points).bit_count()
        internal=base_internal+optional-counts[all_bits^mask]
        siblings=internal+1-points if points else 0
        blocks=2*(points+internal)-(not ix.names and bool(points))
        best.append((base_price+incremental[mask]+32*siblings+hash_price*blocks,mask))
    # Prefix each lower bound mask with its cheapest superset of actual terminal anchors.
    for i in range(K):
        bit=1<<i
        for mask in range(masks):
            if not mask&bit:best[mask]=min(best[mask],best[mask|bit])
    return best


def solve(instance,*,hash_price=0,external=()):
    if type(hash_price) is not int or hash_price<0:
        raise ValueError('a nonnegative integral tariff is required')
    ix=instance.index;w=instance.w;keys=sorted(instance.mandatory);K=len(keys)
    ext=[]
    for p,k in external:
        if hash_price or k in instance.mandatory or (k,p) not in ix.occ_id:
            raise ValueError('external facts must be independent, certified chronological rows with a byte-only tariff')
        ext.append(ix.occ_id[k,p])
    ext=sorted(set(ext));external_cursor=0
    counts=dict(present_keys=K,external_rows=len(ext),visited_nodes=0,relaxations=0,max_table_states=0)
    def summary(price):
        return dict(score=price,lower_bound=price,optimal=True,method='ordered-tree-dp',**counts)
    terminal=terminal_choices(instance,keys,hash_price)
    if not keys:return {},summary(terminal[0][0])
    def events(i,k):
        for j,p in enumerate(ix.by_key[k]):yield ix.occ_id[k,p],i,j,p
    rows=list(merge(*(events(i,k) for i,k in enumerate(keys))))
    mandatory=[{j for a,b in instance.mandatory[k] for j in range(a,b)} for k in keys]
    gaps=[{a for a,b in instance.mandatory[k] if a==b} for k in keys]
    optional_hash={p for _,_,_,p in rows if p not in instance.output and p not in instance.known}
    shared=any(p==r[3] and p in optional_hash for (_,_,_,p),r in zip(rows,rows[1:]))
    counts['shared_digest_bit']=shared
    mask=(1<<K)-1;paid_bit=1<<K if shared else 0
    states=range(1<<(K+int(shared)))
    cursor=0
    def leaf(t):
        _,i,j,p=rows[t];bit=1<<i
        repeated=t>0 and rows[t-1][3]==p;out={}
        for initial in states:
            incoming=int(bool(initial&bit))
            paid=repeated and bool(initial&paid_bit)
            for edge in (0,1):
                if not edge and j in mandatory[i]:continue
                following=((initial&mask)&~bit)|(bit if edge else 0)
                if p in optional_hash and (paid or edge):following|=paid_bit
                row_fee=w+2*hash_price+32*(p in optional_hash and not paid)
                for site in range(max(incoming,edge,int(j in gaps[i])),2):
                    anchor=site-edge
                    price=(site-incoming)*(2*w+32*(j>0))+edge*row_fee+anchor*(1+2*w+2*hash_price)
                    improve(out,(initial,following,anchor,edge),price,(i,j,site,edge))
        return out
    def sibling(active,child,full,width):
        if child or not active:return 0
        return min(32,2*w+hash_price*(4*width-2)) if full else 32
    def descend(start,width):
        nonlocal cursor,external_cursor
        counts['visited_nodes']+=1
        if cursor==len(rows) or rows[cursor][0]>=start+width:
            first=external_cursor
            while external_cursor<len(ext) and ext[external_cursor]<start+width:external_cursor+=1
            full=int(external_cursor-first==width)
            return {(v,v,0,full):(0,None) for v in states}
        if width==1:
            assert rows[cursor][0]==start
            result=leaf(cursor);cursor+=1
            return result
        split=split_size(width);left=descend(start,split);right=descend(start+split,width-split)
        followers=defaultdict(list)
        for (mid,hi,live,full),v in right.items():followers[mid].append((hi,live,full,*v))
        out={}
        for (lo,mid,active,complete),(a,sa) in left.items():
            for hi,live,full,b,sb in followers[mid]:
                counts['relaxations']+=1
                on=active|live
                fee=a+b+2*hash_price*on+sibling(on,active,complete,split)+sibling(on,live,full,width-split)
                trace=(sa,sb) if sa is not None and sb is not None else sa or sb
                improve(out,(lo,hi,on,complete&full),fee,trace)
        counts['max_table_states']=max(counts['max_table_states'],len(out))
        return out
    final=descend(0,len(ix.rows));assert cursor==len(rows)
    must_end=sum(1<<i for i,k in enumerate(keys) if len(ix.by_key[k]) in gaps[i])
    choices=[]
    for (before,outgoing,active,full),(price,trace) in final.items():
        if before:continue
        carry=outgoing&mask
        closure,chosen=terminal[carry|must_end]
        choices.append((price+closure-(2*w+32)*carry.bit_count(),trace,chosen))
    price,trace,last=min(choices,key=lambda x:x[0])
    sites=[[False]*(len(ix.by_key[k])+1) for k in keys]
    edges=[[False]*len(ix.by_key[k]) for k in keys];stack=[trace]
    while stack:
        value=stack.pop()
        if len(value)==2:stack.extend(value)
        else:
            i,j,used,replayed=value
            sites[i][j]=used;edges[i][j]=replayed
    result={}
    for i,k in enumerate(keys):
        sites[i][-1]=bool(last&(1<<i));n=len(edges[i]);j=0;ranges=[]
        while j<=n:
            if not sites[i][j]:j+=1;continue
            start=j
            while j<n and edges[i][j]:j+=1
            ranges.append((start,j));j+=1
        result[k]=ranges
    return result,summary(price)
