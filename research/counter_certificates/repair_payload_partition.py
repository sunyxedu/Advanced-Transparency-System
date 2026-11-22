"""Exact multicast payload cost and a bounded-inversion layout for variable-sized row repairs."""

from packed_digit_runs import require


def profiles(lengths,holes):
    return [sorted((lengths[i] for i in set(missed)),reverse=True) for missed in holes]


def stripe_words(shapes):
    return sum(max((v[j] if j<len(v) else 0 for v in shapes),default=0)
               for j in range(max(map(len,shapes),default=0)))


def flat_words(shapes):return max(map(sum,shapes),default=0)


def ranges(shapes,cap):
    """Minimum common words amongst all consecutive column-band partitions of maximum individual solve size cap."""
    require(cap>0 and shapes,'invalid repair band width')
    end=max((max(v,default=0) for v in shapes),default=0)
    pref=[]
    for shape in shapes:
        cursor=len(shape)
        sizes=[0]
        for x in range(end):
            while cursor and shape[cursor-1]<=x:cursor-=1
            sizes.append(sizes[-1]+cursor)
        pref.append(sizes)
    costs=[(0,0)]+[None]*end;prev=[None]*(end+1)
    for b in range(1,end+1):
        for a in range(b-1,max(-1,b-cap-1),-1):
            fee=max(row[b]-row[a] for row in pref)
            if fee>cap:break
            if costs[a] is None:continue
            proposal=costs[a][0]+fee,costs[a][1]+1
            if costs[b] is None or proposal<costs[b]:costs[b]=proposal;prev[b]=a
    require(costs[-1] is not None,'a single repair column exceeds the work budget')
    bands=[];b=end
    while b:
        a=prev[b];bands.append((a,b,max(row[b]-row[a] for row in pref)));b=a
    return list(reversed(bands))


def greedy(shapes,cap):
    end=max((max(v,default=0) for v in shapes),default=0)
    result=[];a=0
    while a<end:
        def cost(b):return max(sum(max(0,min(n,b)-a) for n in row) for row in shapes)
        lo=a;hi=end+1
        while hi>lo+1:
            mid=(hi+lo)//2
            if cost(mid)<=cap:lo=mid
            else:hi=mid
        require(lo>a,'no feasible column band')
        result.append((a,lo,cost(lo)));a=lo
    return result


def make_bands(values,plan):
    """Each registered band is itself an append-ordered word stream, suitable for the same prefix archive."""
    from array import array
    from prefix_moment_archive import transform
    from universal_row_repair import symbols
    rows=[symbols(v) for v in values];out=[]
    for a,b,fee in plan:
        terms=array('Q',(w for row in rows for w in row[a:b]))
        out.append((a,b,list(transform(terms,0,0,fee))))
    return out


def restore_bands(guesses,holes,errors,tags,bands,*,byte_limit=1<<30):
    from universal_row_repair import locate_rows,stream_difference,Vandermonde,symbols,tags as tag_of
    lengths,bad,expected=locate_rows(guesses,holes,errors,tags,byte_limit=byte_limit)
    total=[(n+6)//7 for n in lengths];at=0
    missing={i:bytearray() for i in bad};price=0
    for a,b,values in bands:
        require(type(a) is int and type(b) is int and a==at and a<b,'invalid column partition');at=b
        ids=[];count=0
        for i,num in enumerate(total):
            w=max(0,min(num,b)-a)
            if i in bad:ids.extend(range(count,count+w))
            count+=w
        require(len(ids)<=len(values),'not enough public column-band parity')
        def known():
            for i,v in enumerate(guesses):
                if i in bad:yield from (0 for _ in range(max(0,min(total[i],b)-a)))
                else:yield from symbols(v[a*7:b*7])
        y=Vandermonde(ids).solve(stream_difference(values[:len(ids)],known()))
        pos=0
        for i in sorted(bad):
            w=max(0,min(total[i],b)-a)
            for symbol in y[pos:pos+w]:
                require(symbol<1<<56,'invalid repaired original word')
                missing[i].extend(int(symbol).to_bytes(7,'little'))
            pos+=w
        price+=len(ids)
    out=list(guesses)
    for i,v in missing.items():
        l=lengths[i]
        require(total[i]<=at and len(v)==7*total[i] and not any(v[l:]),'incomplete or noncanonical repaired row')
        out[i]=bytes(v[:l]);require(tuple(expected[i])==tag_of(out[i])[:len(tags)],'different repaired source header')
    return out,dict(suspect=sorted(bad),payload_words=price)
