"""Prove and verify a new backward row from a previously held single head."""

from bisect import bisect_left
from dataclasses import dataclass

from backward_radix_rows import (LIMIT,ZERO,Row,Writer,digit,digit_layout,divergence,empty_table,
                                 fields,join,natural,recover,row_hash,split_at,vector_root,word)
from packed_digit_runs import require


COL=b"RdCol001"
TAB=b"RdTab001"


def visit(n,indices,domain,outside,inside):
    """Traverse the minimal native cut once. Open leaves appear in ascending order."""
    cursor=0
    def walk(a,w):
        nonlocal cursor
        if cursor==len(indices) or indices[cursor]>=a+w:
            return outside(a,w)
        require(indices[cursor]>=a,"unordered radix cut")
        if w==1:
            cursor+=1
            return inside(a)
        k=split_at(a,w,domain)
        return join(domain,walk(a,k),walk(a+k,w-k))
    value=walk(0,n)
    require(cursor==len(indices),"radix cut exceeds tree")
    return value


def disclose(n,indices,domain,subroot):
    sides=[]
    exposed=[]
    def walk(a,w,start,stop):
        if start==stop:
            sides.append(subroot(a,w))
        elif w==1:
            exposed.append(subroot(a,1))
        else:
            k=split_at(a,w,domain)
            mid=bisect_left(indices,a+k,start,stop)
            walk(a,k,start,mid)
            walk(a+k,w-k,mid,stop)
    walk(0,n,0,len(indices))
    return exposed,sides


def check_cut(n,indices,values,sides,domain):
    # The only openings here are contiguous intervals or at most two digits.
    require(len(values)==len(indices) and len(sides)<=min(n,4*n.bit_length()+2) and
            all(word(v) for v in (*values,*sides)),
            "invalid radix cut values")
    ss=iter(sides)
    vs=iter(values)
    def hidden(_a,_w):
        v=next(ss,None)
        require(v is not None,"missing radix boundary")
        return v
    result=visit(n,indices,domain,hidden,lambda _:next(vs))
    require(next(ss,None) is None,"surplus radix boundary")
    return result


def section(target,current,upper,new_layout,old_layout):
    j=-1 if target==current else divergence(new_layout,target,current)
    require(j<upper,"row is outside its alleged target-child prefix")
    stop=min(upper,len(old_layout))
    start=min(max(j,0),stop)
    return j,start,stop


def make_transition(bank,seq,target,profile,get_piece):
    require(natural(seq) and 1<=seq<=len(bank) and natural(target) and target<=bank[seq-1].slots,
            "invalid radix write")
    layout=digit_layout(max(bank[seq-1].slots,target+1),profile)
    upper=len(layout)
    steps=[]
    while seq:
        row=bank[seq-1]
        old_layout=digit_layout(row.slots,profile)
        j,a,b=section(target,row.slot,upper,layout,old_layout)
        opened,sides,following,digits=get_piece(row,a,b,j,target)
        steps.append([row.meta(),opened,sides,bank[following-1].root if following else None,digits])
        if not following:break
        require(following<seq and j>=0,"noncausal radix edit route")
        seq,upper=following,j
    return steps


def archived_transition(bank,seq,target,profile,lookup):
    def piece(row,a,b,j,key):
        ids=lookup(row)
        tables,cols=fields(row,bank,profile,ids)
        opened,sides=disclose(len(cols),list(range(a,b)),COL,lambda p,n:vector_root(cols[p:p+n],COL,p))
        if not 0<=j<len(cols):return opened,sides,0,[]
        z,bits=digit_layout(row.slots,profile)[j]
        own,child=digit(row.slot,z,bits),digit(key,z,bits)
        _,boundary=disclose(1<<bits,sorted((own,child)),TAB,lambda p,n:vector_root(tables[j][p:p+n],TAB))
        return opened,sides,ids[j][child],boundary
    return make_transition(bank,seq,target,profile,piece)


def verify_assignment(seq,slots,root,target,body,profile,steps):
    """Authenticate the true preceding state (possibly absent) and construct the new head."""
    require(natural(seq) and natural(slots) and 1<=slots<=seq<LIMIT-1 and word(root) and natural(target)
            and target<=slots and word(body) and isinstance(steps,(tuple,list)) and 1<=len(steps)<=65,
            "invalid radix transition statement")
    capacity=max(slots,target+1)
    layout=digit_layout(capacity,profile)
    columns=[None]*len(layout)
    upper=len(layout)
    expected=root
    prior=None
    for index,step in enumerate(steps):
        require(isinstance(step,(list,tuple)) and len(step)==5,"malformed radix edit step")
        meta,opened,sides,link,digits=step
        require(isinstance(meta,(list,tuple)) and len(meta)==4 and all(isinstance(v,(list,tuple)) for v in
                (opened,sides,digits)) and (link is None or word(link) and link!=ZERO),"malformed radix edit fields")
        i,y,s,old_body=meta
        require(all(natural(v) for v in (i,y,s)) and y<s<=i and word(old_body),"bad radix edit header")
        if index==0:
            require(i==seq and s==slots,"different old radix head")
        else:
            require(i<old_i and s<=old_s and y>>layout[upper][0]==target>>layout[upper][0],
                    "unrelated preceding radix row")
        old_i,old_s=i,s
        old_layout=digit_layout(s,profile)
        j,a,b=section(target,y,upper,layout,old_layout)
        base=check_cut(len(old_layout),list(range(a,b)),opened,sides,COL)
        require(row_hash(i,y,s,old_body,base)==expected,"unlicensed old radix edit row")
        for l in range(max(0,j+1),upper):
            columns[l]=opened[l-a] if l<len(old_layout) else empty_table(layout[l][1])
        if j<0:
            require(link is None and not digits,"redundant radix equality branch")
            prior=old_body
        else:
            z,bits=layout[j]
            own,child=digit(y,z,bits),digit(target,z,bits)
            if j>=len(old_layout):
                require(own==0 and child!=0 and link is None and not digits,"incorrect implicit high zero branch")
                columns[j]=recover(expected,0,1<<bits,[empty_table(l) for l in range(bits)],TAB)
            else:
                ends=sorted((own,child))
                source=[ZERO if k==own else link or ZERO for k in ends]
                require(check_cut(1<<bits,ends,source,digits,TAB)==opened[0],"wrong old masked child vector")
                columns[j]=check_cut(1<<bits,ends,[expected if k==own else ZERO for k in ends],digits,TAB)
            if link is None:
                for l in range(j):columns[l]=empty_table(layout[l][1])
        if link is None:
            require(index+1==len(steps),"extra radix edit rows")
            break
        require(index+1<len(steps),"unfinished radix edit")
        expected,upper=link,j
    col_root=vector_root(columns,COL)
    value=row_hash(seq+1,target,capacity,body,col_root)
    return Row(seq+1,target,capacity,body,value,col_root),prior


@dataclass(slots=True)
class Node:
    value:bytes
    left:object=None
    right:object=None


def build_columns(values,a=0):
    n=len(values)
    if n==1:return Node(values[0])
    k=split_at(a,n,COL)
    left=build_columns(values[:k],a)
    right=build_columns(values[k:],a+k)
    return Node(join(COL,left.value,right.value),left,right)


def trim(node,a,n,limit):
    if a>=limit:
        node.left=node.right=None
    elif a+n>limit and node.left is not None:
        k=split_at(a,n,COL)
        trim(node.left,a,k,limit)
        trim(node.right,a+k,n-k,limit)


def open_columns(node,n,low,high):
    chosen=[]
    sides=[]
    def walk(cur,a,w):
        require(cur is not None,"a required live column was evicted")
        if a>=high or a+w<=low:
            sides.append(cur.value)
        elif w==1:
            chosen.append(cur.value)
        else:
            k=split_at(a,w,COL)
            walk(cur.left,a,k)
            walk(cur.right,a+k,w-k)
    walk(node,0,n)
    return chosen,sides


class LiveWriter(Writer):
    """Create the same old-to-new proof using only live child tables, a pruned header cache and row headers."""
    def __init__(self,profile=1):
        super().__init__(profile)
        self.bank=[]
        self.owners={}
        self.active={}

    def proof(self,target):
        def piece(row,a,b,j,key):
            known=self.active.get(row.seq)
            node=known[0] if known is not None else Node(row.columns)
            shape=digit_layout(row.slots,self.profile)
            opened,sides=open_columns(node,len(shape),a,b)
            if not 0<=j<len(shape):return opened,sides,0,[]
            z,width=shape[j]
            p=row.slot>>(z+width)
            require(self.owners[z,p]==row.seq,"wrong current owner of digit table")
            table=self.tables[z,p]
            own,child=digit(row.slot,z,width),digit(key,z,width)
            _,boundary=disclose(1<<width,sorted((own,child)),TAB,table.subroot)
            return opened,sides,table.ids.get(child,0),boundary
        return make_transition(self.bank,len(self.bank),target,self.profile,piece)

    def append(self,slot,body,*,capture=False):
        row,ids=super().append(slot,body,capture=capture)
        self.bank.append(row)
        shape=digit_layout(row.slots,self.profile)
        cols=[]
        retire={}
        for j,(z,bits) in enumerate(shape):
            p=slot>>(z+bits)
            old=self.owners.get((z,p))
            if old is not None:retire[old]=min(j,retire.get(old,j))
            self.owners[z,p]=row.seq
            cols.append(self.tables[z,p].masked(digit(slot,z,bits)))
        for old,limit in retire.items():
            node,size=self.active[old]
            if limit:trim(node,0,size,limit)
            else:del self.active[old]
        self.active[row.seq]=build_columns(cols),len(cols)
        return row,ids
