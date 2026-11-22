"""Independently audit trailing q-Pascal minors, adjacent information transfer and wraparound diagonal strips."""

from itertools import combinations,product
import json
from math import prod
from random import Random

from prefix_moment_archive import G,P


def determinant(matrix,p):
    a=[list(row) for row in matrix];d=1
    for k in range(len(a)):
        pivot=next((i for i in range(k,len(a)) if a[i][k]%p),None)
        if pivot is None:return 0
        if pivot!=k:a[k],a[pivot]=a[pivot],a[k];d=-d
        mul=a[k][k]%p;d=d*mul%p;inv=pow(mul,-1,p)
        for i in range(k+1,len(a)):
            q=a[i][k]*inv%p
            for j in range(k+1,len(a)):a[i][j]=(a[i][j]-q*a[k][j])%p
    return d


def pascal(p,q,N):
    rows=[];f=[1];count=0;adjacent=0;counter=None
    for t in range(N):
        row=[1]+[(rows[-1][i-1]+pow(q,i,p)*rows[-1][i])%p for i in range(1,t)]+([1] if t else [])
        rows.append(row+[0]*(N-1-t))
        if t:f.append(f[-1]*(1-pow(q,t,p))%p)
        weights=[f[t]*pow(f[i]*f[t-i],-1,p)%p for i in range(t+1)]
        assert row==weights
        for r in range(1,t+2):
            row_factor=prod(f[t-j]*pow(f[t],-1,p)*(-1)**j*pow(q,j*t-j*(j-1)//2,p) for j in range(r))%p
            for cols in combinations(range(t+1),r):
                xs=[pow(q,-i,p) for i in cols]
                formula=row_factor*prod(weights[i] for i in cols)*prod(xs[v]-xs[u] for u,v in combinations(range(r),2))%p
                actual=determinant([[rows[t-j][i] for i in cols] for j in range(r)],p)
                assert actual==formula and actual!=0
                count+=1
                if min(cols)+r-1==max(cols)==t-r:adjacent+=1
    for a,b in combinations(range(N),2):
        for i,j in combinations(range(a+1),2):
            if not determinant([[rows[a][i],rows[a][j]],[rows[b][i],rows[b][j]]],p):
                counter=dict(rows=[a,b],columns=[i,j]);break
        if counter:break
    return dict(field=p,q=q,all_consecutive_row_minors=count,adjacent_consecutive_transfers=adjacent,
                nonconsecutive_singular_example=counter)


def strips():
    random=Random(6761);data=[random.randrange(P) for _ in range(47)]
    def S(n,d):return sum(x*pow(G,i*d,P) for i,x in enumerate(data[:n]))%P
    tests=0;wraps=0
    for B in (1,2,3,5,7,8,11):
        slots=[(S(m,m%B),S(m,B+m%B)) for m in range(len(data)+1)]
        for n in range(len(data)+1):
            for r in range(B+1):
                for bounded in (False,True):
                    e=B+n%B if bounded else n
                    a=[0]+[data[n-t]*pow(G,-e*t+t*(t+1)//2,P)%P if t<=n else 0 for t in range(1,r)]
                    b=[pow(G,-k*(k-1)//2,P) for k in range(r)]
                    for j in range(r):
                        m=n-j
                        prefix=0 if m<=0 else slots[m][int(j<=n%B)] if bounded else S(m,m)
                        if bounded and 0<m and j>n%B:wraps+=1
                        tail=pow(G,n*e-n*j+j*(j-1)//2,P)*sum(a[t]*b[j-t] for t in range(j+1))
                        assert (prefix+tail)%P==S(n,e-j)
                        tests+=1
    return dict(conditioned_cells=tests,wrapped_earlier_lanes=wraps)


def cardinality():
    tests=0
    for n in range(5):
        for r in range(6):
            m={tuple(sum(x*pow(2,i*(n-j),5) for i,x in enumerate(xs))%5 for j in range(r))
               for xs in product(range(5),repeat=n)}
            assert len(m)==5**min(r,n);tests+=1
    return tests


if __name__=='__main__':
    print(json.dumps(dict(minors=[pascal(17,3,13),pascal(P,pow(G,-1,P),12)],ordinary_strips=strips(),
                          finite_diagonal_output_cardinalities=cardinality()),sort_keys=True))
