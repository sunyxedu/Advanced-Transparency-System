"""Infer and minimize original right-spine depth proofs using the ordered integer leaf domain."""

from ct_semantic_index import varint
from packed_digit_runs import require


OPAQUE=('min',0)


def possible_heights(guards,start,last,endpoints):
    """Return the minimum old heights and an exactness flag for each, or None if impossible."""
    m=len(guards)
    if m!=len(endpoints) or last<start:
        return None
    minimum=[0]*m
    following=-1
    for i in reversed(range(m)):
        kind,depth=guards[i]
        h=max(following+1,depth)
        if kind=='equal' and h!=depth:
            return None
        minimum[i]=following=h
    slack=[0]*m
    previous=start-1
    left=0
    occupied=0
    for i in range(m+1):
        if i<m:
            occupied+=1<<minimum[i]
            p=endpoints[i]
            if (p is not None)!=(guards[i][0]=='equal'):
                return None
            if p is None:
                continue
            if not previous<p<last:
                return None
            stop=i+1
        else:
            p=last-1
            stop=m
        remaining=p-previous-occupied
        if remaining<0:
            return None
        for j in range(left,stop):
            slack[j]=remaining
        left,previous,occupied=stop,p,0
    rise=0
    anchored=False
    fixed=[]
    for i in range(m):
        if not i or minimum[i-1]!=minimum[i]+1:
            rise=0
            anchored=False
        anchored|=guards[i][0]=='equal'
        rise+=1<<minimum[i]
        fixed.append(anchored or rise>slack[i])
    return minimum,fixed


def entails(guards,needs,start,last,endpoints):
    """Decide the requested heights in every structural completion of these disclosed positions."""
    outcome=possible_heights(guards,start,last,endpoints)
    if outcome is None or len(guards)!=len(needs):
        return False
    minimum,fixed=outcome
    return all(minimum[i]>=h and (kind!='equal' or minimum[i]==h and fixed[i])
               for i,(kind,h) in enumerate(needs))


def plan(heights,ends,first_exact,bound,start):
    """Minimize all depth and endpoint bytes for an exact suffix and one preceding lower bound."""
    m=len(heights)
    s=first_exact
    require(0<=s<=m and len(ends)==m and (not s or heights[s-1]>=bound),'incorrect old peak specification')
    result=[OPAQUE]*m
    if s==m:
        if m:
            result[-1]=('equal',bound) if heights[-1]==bound else ('min',bound)
        return result
    # The last peak of each normalized plateau must be typed to certify its minimum.
    l=s
    first_end=s
    while l<m:
        r=l
        while r+1<m and heights[r+1]==heights[r]-1:
            r+=1
        result[r]='equal',heights[r]
        if l==s:
            first_end=r
        else:
            prefix=0
            best=l
            for j in range(l,r+1):
                prefix+=1<<heights[j]
                if ends[j]-ends[l-1]-prefix < 1<<heights[l]:
                    best=j
            result[best]='equal',heights[best]
        l=r+1
    a=heights[s]
    unit=1<<a
    columns=(1<<s)-1
    preceding=s>0 and bound>a+1
    best=None
    def consider(j,guard,extra):
        nonlocal best
        typed=0 if j==first_end else 32*(heights[j]-1)+len(varint(ends[j]))
        candidate=(extra+typed,j,guard)
        if best is None or candidate<best:
            best=candidate
    used=0
    for j in range(s,first_end+1):
        used+=1<<heights[j]
        capacity=ends[j]-start+1-used
        if not preceding:
            if j==s or capacity-columns*(2*unit)<(2*columns+1)*unit:
                consider(j,OPAQUE,0)
            continue
        # A typed preceding endpoint makes this one gap local to the first suffix plateau.
        old_h=heights[s-1]
        if j==s or ends[j]-ends[s-1]-used<unit:
            consider(j,('equal',old_h),32*(old_h-1)+len(varint(ends[s-1])))
        numerator=capacity-unit
        d=bound if j==s or numerator<0 else max(bound,(numerator//columns).bit_length())
        if d<=old_h:
            consider(j,('min',d),32*d)
    _,j,prior=best
    result[j]='equal',heights[j]
    if s:
        result[s-1]=prior
    return result
