"""Shared native array/posting paths and original raw bodies for one historical checkpoint."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256

from catalog_returned_runs import positions as positions_encoding,unpositions
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from incidence_directory import hashes
from incidence_merkle import POST,join,opaque,post_leaf,post_split
from packed_digit_runs import require
from vindex_cold_public import decode_increasing,encode_increasing


def subset(n,ranks,split,tag,*,node=None,known=None,proof=None):
    """Canonical left-to-right cut for the given true native recursive shape."""
    make=known is None
    require(type(n)is int and n>0 and ranks and all(type(i)is int and 0<=i<n for i in ranks)
            and all(a<b for a,b in zip(ranks,ranks[1:])),"wrong marked intervals")
    if not make:
        words=iter(hashes(proof))
        require(set(known)==set(ranks),"missing authorized marked leaves")
    opened={};hidden=[];visits=0;cursor=0
    def go(v,base,size):
        nonlocal visits,cursor
        if cursor==len(ranks) or ranks[cursor]>=base+size:
            if make: hidden.append(v.digest); return v
            return opaque(next(words,None))
        if size==1:
            require(ranks[cursor]==base,"unexpected marked rank")
            cursor+=1
            if make: opened[base]=v;return v
            return known[base]
        visits+=1
        width=split(size)
        left=go(v.left if make else None,base,width)
        right=go(v.right if make else None,base+width,size-width)
        return v if make else join(tag,left,right)
    root=go(node,0,n)
    require(cursor==len(ranks) and (make or next(words,None) is None),"extra native sides")
    return root,opened,b"".join(hidden),visits


def active(queries):
    keys=list(dict.fromkeys(k for k,lo,hi,last in queries if lo<hi))
    return keys if all(a<b for a,b in zip(keys,keys[1:])) else sorted(keys)


def question_rows(queries,names,raw_size):
    from ct_semantic_index import key_bytes
    ids={k:i for i,k in enumerate(names)}
    by_name=defaultdict(list)
    for i,(k,lo,hi,last) in enumerate(queries):
        require(key_bytes(k) and type(lo)is int and type(hi)is int and 0<=lo<=hi<=raw_size
                and type(last)is bool,"wrong protected range")
        if lo<hi and k in ids:by_name[k].append((i,lo,hi,last))
    return by_name


def ranks(n,a,m,last):
    require(type(a)is int and 0<=a<=n and type(m)is int and 0<=m<=n
            and (not last or m<=1),"wrong posting rank count")
    b=a if last else a+m
    require(b<=n and (not last or not m or a>0),"impossible posting result")
    lower=a-m if last else a
    before=bool(a) and (not last or not m)
    return lower,b,([a-1] if before else [])+([b] if b<n else [])


def range_union(spans):
    """Consecutive native ranks in all requested windows; sorting costs depend on window count, not output length."""
    out=[];through=0
    for a,b in sorted(spans):
        if b>through:
            out.extend(range(max(through,a),b))
            through=b
    return out


def _write_posts(queries,rows,positions,raw_size):
    """rows[k]=(native count, native POST); locate for this historical count only."""
    names=sorted(rows)
    plan=question_rows(queries,names,raw_size)
    answers=[[] for _ in queries];sections=[];guard_hashes={};stats=dict(post_forks=0,post_sides=0)
    for k in names:
        n,root=rows[k];ps=positions[k]
        meta=[];returned=set();guards=set();spans=[]
        for ix,lo,hi,last in plan[k]:
            b=bisect_left(ps,hi,0,n)
            a=b if last else bisect_left(ps,lo,0,b)
            hit=(ps[b-1:b] if b and ps[b-1]>=lo else []) if last else ps[a:b]
            hit=list(hit);answers[ix]=hit
            which,wire=positions_encoding(hit,lo,hi)
            reverse=n-a<a
            meta.append([which|4*reverse,n-a if reverse else a,len(hit),wire])
            first,b,sides=ranks(n,a,len(hit),last)
            spans.append((max(0,a-1),min(n,b+1)))
            returned.update(range(first,first+len(hit)));guards.update(sides)
        guard_ranks=sorted(guards-returned)
        marked=range_union(spans)
        _,leaves,hidden,visits=subset(n,marked,post_split,POST,node=root)
        gp=[]
        for r in guard_ranks:
            p,h=leaves[r].value
            require(p==ps[r] and guard_hashes.setdefault(p,h)==h,"different original native guard")
            gp.append(p)
        sections.append([meta,encode_increasing(gp),hidden])
        stats["post_forks"]+=visits;stats["post_sides"]+=len(hidden)//32
    used=sorted({p for ans in answers for p in ans})
    missing=sorted(guard_hashes.keys()-set(used))
    stats.update(unique_returned=len(used),logical_returns=sum(map(len,answers)),distinct_extra_guard_hashes=len(missing))
    return [sections,b"".join(guard_hashes[p] for p in missing)],answers,used,stats


def _read_posts(queries,counts,raw_size,wire,bodies):
    """Validate each native posting root and every window against globally distinct real bodies."""
    sections,word_tape=wire
    names=sorted(counts); jobs=question_rows(queries,names,raw_size)
    require(len(sections)==len(names),"wrong set of requested POST material")
    answers=[[] for _ in queries]; prepared=[];guard_positions=set()
    for k,(meta,gp,hidden) in zip(names,sections,strict=True):
        n=counts[k]
        require(type(n)is int and n>0 and len(meta)==len(jobs[k]),"wrong posting population or windows")
        leaves={};guards=set();ranges=[];spans=[]
        for (ix,lo,hi,last),(flags,at,m,data) in zip(jobs[k],meta,strict=True):
            require(type(flags)is int and 0<=flags<8 and type(at)is int,"wrong protected position encoding")
            a=n-at if flags&4 else at
            first,b,wanted=ranks(n,a,m,last)
            spans.append((max(0,a-1),min(n,b+1)))
            ps=unpositions(flags&3,data,lo,hi,m)
            require(all(lo<=p<hi for p in ps),"raw ranks beyond the protected window")
            answers[ix]=ps
            for r,p in enumerate(ps,first):
                require(leaves.setdefault(r,p)==p,"two values for an authenticated posting rank")
            guards.update(wanted);ranges.append((a,b,lo,hi,bool(a) and (not last or not m)))
        unseen=sorted(guards-leaves.keys());pvals=decode_increasing(gp)
        require(len(pvals)==len(unseen),"missing shared ordered POST guards")
        leaves.update(zip(unseen,pvals,strict=True));guard_positions.update(pvals)
        marked=range_union(spans)
        require(len(marked)==len(leaves),"incomplete shared native ranks")
        require(all(0<=p<raw_size for p in leaves.values()) and
                all(leaves[a]<leaves[b] for a,b in zip(marked,marked[1:])),"inconsistent original rank order")
        for a,b,lo,hi,before in ranges:
            require((not before or leaves[a-1]<lo) and (b==n or leaves[b]>=hi),
                    "incomplete original output at a native boundary")
        prepared.append((k,n,marked,leaves,hidden))
    used=sorted({p for hit in answers for p in hit})
    require(len(used)==len(bodies) and all(type(b)is bytes for b in bodies),"wrong deduplicated original bodies")
    raw=dict(zip(used,bodies,strict=True));h={p:TreeHash.leaf(b) for p,b in raw.items()}
    missing=sorted(guard_positions-h.keys())
    words=hashes(word_tape);require(len(missing)==len(words),"wrong original guard digests")
    h.update(zip(missing,words,strict=True))
    roots={}
    for k,n,marked,leaves,hidden in prepared:
        known={r:post_leaf(leaves[r],h[leaves[r]]) for r in marked}
        root,_,_,_=subset(n,marked,post_split,POST,known=known,proof=hidden)
        roots[k]=root
    return roots,[[[p,raw[p]] for p in hit] for hit in answers],used


def _relabel(queries,alias):
    return [(alias.get(k,k),lo,hi,last) for k,lo,hi,last in queries]


def write_posts(queries,rows,positions,raw_size,*,choices=None):
    base=_write_posts(queries,rows,positions,raw_size)
    alternatives=[base]
    keys=sorted(rows);buckets=defaultdict(list);pairs=[];alias={}
    for i,k in enumerate(keys):
        n,root=rows[k]
        buckets[n,positions[k][n-1]].append(i)
    for candidates in buckets.values():
        if len(candidates)<2:continue
        by_root={}
        for i in candidates:
            k=keys[i];j=by_root.setdefault(rows[k][1].digest,i)
            if j!=i:
                pairs.append([i,j]);alias[k]=keys[j]
    pairs.sort()
    if pairs:
        kept={k:row for k,row in rows.items() if k not in alias}
        payload,answers,used,metrics=_write_posts(_relabel(queries,alias),kept,positions,raw_size)
        require((answers,used)==(base[1],base[2]),"equal roots changed the actual chronological outputs")
        metrics["shared_equal_roots"]=len(pairs)
        alternatives.append(([b"IPshare1",pairs,payload],answers,used,metrics))
    if choices is not None:choices.extend(alternatives)
    return min(alternatives,key=lambda item:len(encode(item[0])))


def read_posts(queries,counts,raw_size,wire,bodies):
    if len(wire)!=3 or wire[0]!=b"IPshare1":
        return _read_posts(queries,counts,raw_size,wire,bodies)
    _,pairs,actual=wire
    keys=sorted(counts);alias={};last=-1
    for i,j in pairs:
        require(type(i)is int and type(j)is int and last<i<len(keys) and 0<=j<i and keys[j] not in alias
                and counts[keys[i]]==counts[keys[j]],"invalid genuine POST alias")
        alias[keys[i]]=keys[j];last=i
    kept={k:n for k,n in counts.items() if k not in alias}
    roots,answers,used=_read_posts(_relabel(queries,alias),kept,raw_size,actual,bodies)
    roots.update((k,roots[rep]) for k,rep in alias.items())
    return roots,answers,used
