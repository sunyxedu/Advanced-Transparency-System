"""A shared backward search proof with implicit dense defaults and verified cross-row digest reuse."""

from bisect import bisect_left,bisect_right
from collections import defaultdict

import birth_predecessors as births
from backward_radix_rows import (ZERO,body_hash,digit,digit_layout,divergence,empty_table,fields,join,natural,
                                 row_hash,split_at,word)
from backward_radix_service import POST_EMPTY
from compact_manifest_projection import natural as take_int
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require


TAB=b"RdTab001"
COL=b"RdCol001"


def label(k):
    return (0,b"") if k is None else (1,k)


def allocated(row,z,b,first,size):
    base=(row[1]>>(z+b))<<(z+b)
    last=min((1<<b)-1,(row[2]-1-base)>>z)
    own=digit(row[1],z,b)
    return max(0,min(first+size,last+1)-first)-int(first<=own<first+size)


def implicit(row,shape,j,a,n):
    if j is not None:
        z,b=shape[j]
        return empty_table(n.bit_length()-1) if allocated(row,z,b,a,n)==0 else None
    # A cap keeps optional default derivation linear in the size of a legal ordinary proof.
    if n>8:return None
    roots=[]
    for z,b in shape[a:a+n]:
        if allocated(row,z,b,0,1<<b):return None
        roots.append(empty_table(b))
    def fold(start,size):
        if size==1:return roots[start-a]
        k=split_at(start,size,COL)
        return join(COL,fold(start,k),fold(start+k,size-k))
    return fold(a,n)


class Words:
    def __init__(self,tags=None,literals=None):
        self.values=[]
        self.ids={}
        self.tags=bytearray() if tags is None else Reader(tags)
        self.literals=bytearray() if literals is None else Reader(literals)
        self.writing=tags is None

    def remember(self,v):
        if v not in self.ids:
            self.ids[v]=len(self.values)
            self.values.append(v)
        return v

    def get(self,v=None):
        if self.writing:
            if v not in self.ids:
                self.tags.extend(varint(0))
                self.literals.extend(v)
            else:
                self.tags.extend(varint(1+len(self.values)-1-self.ids[v]))
        else:
            code=take_int(self.tags)
            if code:
                require(code<=len(self.values),"unknown shared radix word")
                v=self.values[-code]
            else:
                v=self.literals.take(32)
                require(v not in self.ids,"redundant shared radix literal")
        return self.remember(v)


def trace(archive,epoch,names,lookup):
    seq=archive.cuts[epoch]
    start=archive.bank[seq-1]
    targets=[archive.ids[births.at(archive.births,name,start.slots-1)] for name in names]
    edges=defaultdict(lambda:defaultdict(dict))
    end={}
    materials={}
    for target in sorted(set(targets)):
        p=seq
        while True:
            row=archive.bank[p-1]
            groups=edges[p]
            if target==row.slot:
                end[p]=archive.bodies[p-1].wire()
                break
            if p not in materials:materials[p]=lookup(row)
            shape=digit_layout(row.slots,archive.writer.profile)
            j=divergence(shape,target,row.slot)
            c=digit(target,*shape[j])
            nxt=materials[p][j][c]
            require(0<nxt<p,"incorrect backward search hint")
            groups[j][c]=nxt
            p=nxt
    return edges,end,materials


def make(archive,epoch,names,lookup=None):
    require(names and all(type(k) is bytes for k in names),"empty or invalid literal batch")
    if lookup is None:
        require(archive.tables is not None,"missing private index")
        lookup=lambda r:archive.tables[r.seq-1]
    edges,end,material=trace(archive,epoch,names,lookup)
    numbers=sorted(edges,reverse=True)
    ix={seq:i for i,seq in enumerate(numbers)}
    meta=bytearray(varint(len(numbers)))
    lines=[]
    terminal=[]
    routes=bytearray()
    for pos,seq in enumerate(numbers):
        row=archive.bank[seq-1]
        if pos:meta.extend(varint(numbers[pos-1]-seq))
        meta.extend(varint(row.slot))
        meta.extend(varint(lines[-1][2]-row.slots if pos else row.slots))
        lines.append([seq,row.slot,row.slots])
        if seq in end:terminal.append([pos,end[seq]])
        for j,group in sorted(edges[seq].items()):
            z,_=digit_layout(row.slots,archive.writer.profile)[j]
            for nxt in (group[c] for c in sorted(group)):
                if pos+1<len(numbers) and archive.bank[numbers[pos+1]-1].slot>>z==archive.bank[nxt-1].slot>>z:
                    require(ix[nxt]==pos+1,"omitted a newer disclosed candidate")
                else:routes.extend(varint(ix[nxt]-pos-1))
    words=Words()
    digests={}
    for seq in reversed(numbers):
        r=archive.bank[seq-1]
        known=words.remember(r.body) if seq in end else words.get(r.body)
        if seq not in material and r.columns is None:
            material[seq]=lookup(r)
        if seq in material:
            vals,cols=fields(r,archive.bank,archive.writer.profile,material[seq])
        else:
            vals=cols=None
        def tree(j,a,n):
            if j is None:
                if cols is None:
                    return r.columns
                return _sub(cols,a,n,COL)
            return _sub(vals[j],a,n,TAB)
        # Even a matching-only row may encode an implicit full column root.
        # Its stored scalar suffices if side regeneration cannot apply.
        colroot=_columns(lines[ix[seq]],archive.writer.profile,edges[seq],digests,words,tree)
        current=row_hash(seq,r.slot,r.slots,known,colroot)
        require(current==r.root,"historical rerouting changed a native row")
        digests[seq]=words.remember(current)
    return [bytes(meta),terminal,bytes(routes),bytes(words.tags),bytes(words.literals)]


def _sub(values,a,n,domain):
    if n==1:return values[a]
    k=split_at(a,n,domain)
    return join(domain,_sub(values,a,k,domain),_sub(values,a+k,n-k,domain))


def _columns(row,profile,links,known,words,tree=None):
    shape=digit_layout(row[2],profile)
    def open_tree(j,n,opened):
        which=sorted(opened)
        domain=COL if j is None else TAB
        def walk(a,w,lo,hi):
            if lo==hi:
                free=implicit(row,shape,j,a,w)
                if free is not None:return words.remember(free)
                return words.get(tree(j,a,w) if tree else None)
            if w==1:return opened[a]
            cut=split_at(a,w,domain)
            mid=bisect_left(which,a+cut,lo,hi)
            left=walk(a,cut,lo,mid)
            right=walk(a+cut,w-cut,mid,hi)
            return words.remember(join(domain,left,right))
        return walk(0,n,0,len(which))
    cols={}
    for j,group in sorted(links.items()):
        opened={cell:known[seq] for cell,seq in group.items()}
        cols[j]=open_tree(j,1<<shape[j][1],opened)
    return open_tree(None,len(shape),cols)


def check(seq,root,names,profile,packet):
    require(natural(seq) and seq>=1 and word(root) and names and all(type(k) is bytes for k in names)
            and isinstance(packet,(list,tuple)) and len(packet)==5,"invalid joint radix request")
    meta,terminal,routes,tags,literals=packet
    require(all(type(part) is bytes for part in (meta,routes,tags,literals)) and isinstance(terminal,(list,tuple)),
            "invalid joint radix encoding")
    reader=Reader(meta)
    count=take_int(reader)
    require(0<count<=min(seq,len(names)*65) and len(terminal)<=len(names),"excessive historical rows")
    rows=[]
    for i in range(count):
        s=seq if not i else rows[-1][0]-take_int(reader)
        y=take_int(reader)
        cap=take_int(reader)
        if i:cap=rows[-1][2]-cap
        require(0<=y<cap<=s and (not i or s<rows[-1][0]),"incorrect joint row chronology")
        rows.append([s,y,cap])
    reader.done()
    bodies={}
    choices={}
    slots=set()
    prev_terminal=-1
    for entry in terminal:
        require(isinstance(entry,(list,tuple)) and len(entry)==2,"bad terminal record")
        i,state=entry
        require(natural(i) and prev_terminal<i<count and isinstance(state,(list,tuple)) and len(state)==4,
                "duplicate or unknown terminal")
        prev_terminal=i
        k,s,n,h=state
        y=rows[i][1]
        require((k is None or type(k) is bytes) and (s is None or type(s) is bytes) and (y==0)==(k is None)
                and (k is None or s is None or k<s) and k not in choices and y not in slots and natural(n) and word(h)
                and (n>0 if y else n==0 and h==POST_EMPTY),"invalid current gap")
        bodies[i]=body_hash(*state)
        choices[k]=(i,s,h)
        slots.add(y)
    ordered=sorted(label(k) for k in choices)
    targets={}
    result={}
    for name in names:
        at=bisect_right(ordered,label(name))-1
        require(at>=0,"no matching gap in joint old state")
        flag,k=ordered[at]
        previous=k if flag else None
        i,next_name,h=choices[previous]
        require(next_name is None or name<next_name,"false requested gap")
        targets[rows[i][1]]=i
        result[name]=h if previous==name else None
    require(len(targets)==len(bodies),"unsought terminal state")
    pending=defaultdict(set)
    pending[0]=set(targets)
    arcs=Reader(routes)
    links=[]
    for i,(s,y,cap) in enumerate(rows):
        needs=pending.pop(i,None)
        require(needs,"unreachable historical row")
        shape=digit_layout(cap,profile)
        grouped=defaultdict(lambda:defaultdict(set))
        for t in needs:
            require(t<cap,"registered target beyond the old row")
            if y==t:
                require(targets[t]==i,"wrong historical state of requested slot")
            else:
                j=divergence(shape,t,y)
                c=digit(t,*shape[j])
                grouped[j][c].add(t)
        edges={}
        for j,group in sorted(grouped.items()):
            z,b=shape[j]
            dst={}
            for c,demands in sorted(group.items()):
                pref=((y>>(z+b))<<b)|c
                idx=i+1
                if idx>=count or rows[idx][1]>>z!=pref:idx+=take_int(arcs)
                require(i<idx<count and rows[idx][1]>>z==pref,"incorrect old cell representative")
                dst[c]=rows[idx][0]
                pending[idx].update(demands)
            edges[j]=dst
        links.append(edges)
    arcs.done()
    words=Words(tags,literals)
    known={}
    for i in reversed(range(count)):
        s,y,cap=rows[i]
        body=words.remember(bodies[i]) if i in bodies else words.get()
        colroot=_columns(rows[i],profile,links[i],known,words)
        known[s]=words.remember(row_hash(s,y,cap,body,colroot))
    words.tags.done()
    words.literals.done()
    require(known[seq]==root,"different authenticated joint radix head")
    return result
