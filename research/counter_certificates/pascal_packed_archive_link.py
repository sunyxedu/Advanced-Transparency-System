"""Certify an alternative ordered native bracketing at one already authenticated original cutoff."""

from struct import pack

from monotone_graph import Reader
from packed_digit_runs import require
from sorted_batch_edit import _Walk,_join,_ops,_pack_ops,_result


TAG=b'BPreord1'


def build(source,target):
    require(source.head.size==target.head.size and source.head.count==target.head.count,
            'different source endpoint for rebracketing')
    if source.head.digest==target.head.digest:
        return b''
    old,new=_Walk(source,1),_Walk(target,1)
    terms=bytearray()
    m=0
    while old.front() is not None:
        a,b=old.ref(),new.ref()
        if a==b:
            terms.extend(pack('>Q',a[0])+a[1])
            old.take(0)
            new.take(0)
            m+=1
        else:
            if a[0]>=b[0]:
                old.split()
            if b[0]>=a[0]:
                new.split()
    require(new.front() is None and 1<m<1<<32,'invalid end of shared native expression')
    return TAG+pack('>I',m)+terms+_pack_ops(old.program,1)+_pack_ops(new.program,1)


def read(approved,wire):
    """Return an authenticated (count,digest) containing exactly the approved original tuple sequence."""
    require(type(wire) is bytes,'invalid native rebracketing evidence')
    if wire==b'':
        return approved.count,approved.digest
    r=Reader(wire)
    require(r.take(8)==TAG,'different bracketing proof version')
    m=r.number(4)
    code_bytes=(2*m-1+7)//8
    require(1<m<=approved.count and len(wire)==12+40*m+2*code_bytes,'impossible bracketing proof size')
    terms=[(r.number(8),r.take(32)) for _ in range(m)]
    require(all(n for n,_ in terms) and sum(n for n,_ in terms)==approved.count,
            'different ordered native cardinality')
    roots=[]
    for _ in range(2):
        stack=[]
        cursor=0
        for op in _ops(r,2*m-1,1):
            if op:
                _join(stack)
            else:
                require(cursor<m,'repeated native term in rebracketing')
                stack.append(terms[cursor])
                cursor+=1
        require(cursor==m,'omitted native term in rebracketing')
        roots.append(_result(stack,approved.count))
    r.done()
    require(roots[0]==(approved.count,approved.digest),'different approved original root in rebracketing')
    return roots[1]
