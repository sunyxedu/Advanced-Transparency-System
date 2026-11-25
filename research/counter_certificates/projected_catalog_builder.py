"""Construct every dyadic-time projection of an alphabetic tree in output-sized work."""

from ct_cold_disclosure import TreeHash
from ferrers_profile import RMQ
from packed_digit_runs import require


def partition(tree,n):
    """Each true internal node is indexed by its unique alphabetic split gap."""
    limits=[None]*(2*n)
    depth=[None]*(n-1)
    ranges=[]
    todo=[(tree,0,False)]
    while todo:
        item,h,leaving=todo.pop()
        if type(item) is int:
            require(0<=item<n and limits[n+item] is None,'invalid or repeated final key rank')
            limits[n+item]=(item,item)
            ranges.append((item,item))
        elif leaving:
            lo2,hi2=ranges.pop()
            lo1,hi1=ranges.pop()
            require(hi1+1==lo2 and limits[hi1] is None,'overlapping or unordered key partitions')
            limits[hi1]=(lo1,hi2)
            depth[hi1]=h
            ranges.append((lo1,hi2))
        else:
            left,right=item
            todo.extend(((item,h,True),(right,h+1,False),(left,h+1,False)))
    require(ranges==[(0,n-1)],'missing final key ranks')
    return limits,RMQ(depth)


def build(tree,order,leaves):
    """Return a compact joint binary DAG and a root list per dyadic time level.

    Row (g,a,b,h) records the least global key subtree g and genuine operands.
    Initial rows are preauthenticated leaf digests in final key-rank order.
    """
    n=len(order)
    require(n and not n&(n-1) and len(leaves)==n and all(type(v) is bytes and len(v)==32 for v in leaves),
            'invalid temporal horizon or leaf commitments')
    seen=bytearray(n)
    for v in order:
        require(type(v) is int and 0<=v<n and not seen[v],'invalid input rank permutation')
        seen[v]=1
    limits,lca=partition(tree,n)
    dag=[(n+i,None,None,h) for i,h in enumerate(leaves)]
    def union(x,y):
        todo=[('merge',x,y)]
        output=[]
        while todo:
            op,a,b=todo.pop()
            if op=='keep':
                output.append(a)
                continue
            if op=='join':
                y=output.pop()
                x=output.pop()
                output.append(len(dag))
                dag.append((a,x,y,TreeHash.join(dag[x][3],dag[y][3])))
                continue
            ga,al,ar,_=dag[a]
            gb,bl,br,_=dag[b]
            a0,a1=limits[ga]
            b0,b1=limits[gb]
            if ga==gb:
                require(al is not None and bl is not None,'two time halves repeat the same leaf')
                todo.extend((('join',ga,0),('merge',ar,br),('merge',al,bl)))
            elif a1<b0 or b1<a0:
                if b1<a0:
                    a,b=b,a
                    a1,b0=b1,a0
                split=lca.at(a1,b0)
                todo.extend((('join',split,0),('keep',b,0),('keep',a,0)))
            else:
                if b0<=a0 and a1<=b1:
                    a,b=b,a
                    ga,al,ar=gb,bl,br
                    b0,b1=a0,a1
                require(al is not None and (b1<=ga or b0>ga),'crossing global subtrees')
                if b1<=ga:
                    todo.extend((('join',ga,0),('keep',ar,0),('merge',al,b)))
                else:
                    todo.extend((('join',ga,0),('merge',ar,b),('keep',al,0)))
        require(len(output)==1,'incomplete projection union')
        return output[0]
    levels=[tuple(order)]
    while len(levels[-1])>1:
        prev=levels[-1]
        levels.append(tuple(union(prev[i],prev[i+1]) for i in range(0,len(prev),2)))
    return dag,levels
