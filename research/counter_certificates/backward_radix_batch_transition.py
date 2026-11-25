"""Open each affected old parent once and apply a whole release from its previous authenticated head."""

from backward_radix_frame import assignments
from backward_radix_joint import COL,TAB,Words,allocated,implicit
from backward_radix_rows import (LIMIT,ZERO,Table,digit,digit_layout,empty_table,join,natural,row_hash,
                                 split_at,vector_root,word)
from backward_radix_transition import Node,open_columns
from compact_manifest_projection import natural as take_int
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require


class FixedMask:
    """Every new assignment through this parent masks the same child."""
    def __init__(self,child,value):
        self.child,self.value=child,value

    def masked(self,child):
        require(child==self.child,"inconsistent changed child")
        return self.value

    def put(self,child,seq,value):
        require(child==self.child,"inconsistent changed child")


class Frontier:
    """The producer uses the live writer. A detached auditor receives only a bounded byte stream."""
    def __init__(self,profile,changes,slots,writer,packet):
        self.profile=profile
        self.changes=changes
        self.tables={}
        self.found=set()
        self.writer=writer
        self.writing=writer is not None
        if self.writing:
            self.meta=bytearray()
            self.words=Words()
        else:
            require(isinstance(packet,(tuple,list)) and len(packet)==3 and all(type(x) is bytes for x in packet),
                    "invalid old radix frontier")
            self.meta=Reader(packet[0])
            self.words=Words(packet[1],packet[2])
        self.targets=list(changes)
        require(all(natural(y) and (changes[y][0] is not None)==(y<slots) and word(changes[y][1])
                    and (y>=slots or word(changes[y][0])) for y in self.targets)
                and self.targets==sorted(self.targets),"invalid proposed slot changes")
        fresh=[y for y in self.targets if y>=slots]
        require(not fresh or fresh[0]==slots and fresh[-1]-slots+1==len(fresh),"skipped a new slot")
        self.layout=digit_layout(slots+len(fresh),profile)

    def integer(self,v):
        if self.writing:
            self.meta.extend(varint(v))
            return v
        return take_int(self.meta)

    def bind_table(self,key,table):
        require(key not in self.tables,"overlapping old radix ownership")
        self.tables[key]=table

    def digit_cut(self,row,z,b,opened,live):
        """Fill a partial binary tree, including the opaque boundaries needed by all later writes."""
        t=Table(b)
        words=self.words
        width=t.width
        parents={width+c for c in opened}
        paths=set(parents)
        while parents!={1}:
            parents={v//2 for v in parents}
            paths.update(parents)
        def walk(i,a,n):
            if i not in paths:
                if allocated(row,z,b,a,n)==0:
                    v=words.remember(empty_table(n.bit_length()-1))
                else:
                    v=words.get(live.subroot(a,n) if self.writing else None)
            elif n==1:
                v=opened[a]
            else:
                v=words.remember(join(TAB,walk(2*i,a,n//2),walk(2*i+1,a+n//2,n//2)))
            t.tree[i]=v
            return v
        return t,walk(1,0,width)

    def columns(self,meta,shape,selected,row):
        lo=min(selected) if selected else 0
        hi=max(selected)+1 if selected else 0
        require(len(selected)==hi-lo,"noncontiguous old owned columns")
        if self.writing:
            cached=self.writer.active.get(row.seq)
            node=cached[0] if cached is not None else Node(row.columns)
            _,outside=open_columns(node,len(shape),lo,hi)
            sides=iter(outside)
        def walk(a,n):
            if a>=hi or a+n<=lo:
                old=next(sides) if self.writing else None
                free=implicit(meta,shape,None,a,n)
                return self.words.remember(free) if free is not None else self.words.get(old)
            if n==1:return selected[a]
            k=split_at(a,n,COL)
            return self.words.remember(join(COL,walk(a,k),walk(a+k,n-k)))
        return walk(0,len(shape))

    def enter(self,issued,parent_seq,parent_slots,prefix,upper,needs,*,head=False):
        row=self.writer.bank[issued-1] if self.writing else None
        seq=parent_seq if head else parent_seq-self.integer(parent_seq-issued if self.writing else None)
        if upper==0:
            slot=prefix
        else:
            slot=self.integer(row.slot if self.writing else None)
        s=parent_slots if head else parent_slots-self.integer(parent_slots-row.slots if self.writing else None)
        require(0<=slot<s<=seq and (head or seq<parent_seq) and
                (head or (slot>>(self.layout[upper][0]))==prefix),"unlicensed old radix row coordinates")
        if self.writing:
            require((seq,slot,s)==(row.seq,row.slot,row.slots),"incorrect live radix locator")
        shape=digit_layout(s,self.profile)
        meta=(seq,slot,s)
        selected={}
        restore=[]
        demand=needs
        for j in reversed(range(upper)):
            if not demand:break
            z,b=self.layout[j]
            parent=slot>>(z+b)
            own=digit(slot,z,b)
            groups={}
            for y in demand:
                groups.setdefault(digit(y,z,b),[]).append(y)
            key=z,parent
            actual=j<len(shape)
            if self.writing and actual:
                require(self.writer.owners[key]==seq,"historical row does not own this live table")
                live=self.writer.tables[key]
            else:live=None
            child_values={own:ZERO}
            for c,requests in groups.items():
                if c==own:continue
                child_prefix=(parent<<b)|c
                if child_prefix<<z<s:
                    require(actual,"occupied child beyond old row width")
                    child_seq=live.ids[c] if self.writing else None
                    child_values[c]=self.enter(child_seq,seq,s,child_prefix,j,requests)
                else:child_values[c]=ZERO
            if actual:
                if len(child_values)==1:
                    free=implicit(meta,shape,j,0,1<<b)
                    masked=self.words.remember(free) if free is not None else self.words.get(
                        live.masked(own) if self.writing else None)
                    self.bind_table(key,FixedMask(own,masked))
                else:
                    table,masked=self.digit_cut(meta,z,b,child_values,live)
                    self.bind_table(key,table)
                    restore.append((table,own))
                selected[j]=masked
            else:
                require(own==0 and parent==0,"incorrect high group before activation")
                table=Table(b)
                self.bind_table(key,table)
                restore.append((table,0))
            demand=groups.get(own,())
        if demand:
            require(len(demand)==1 and demand[0]==slot and slot not in self.found
                    and self.changes[slot][0] is not None,"incorrect old terminal")
            self.found.add(slot)
            body=self.words.remember(self.changes[slot][0])
        else:
            body=self.words.get(row.body if self.writing else None)
        cols=self.columns(meta,shape,selected,row)
        digest=self.words.remember(row_hash(seq,slot,s,body,cols))
        if self.writing:
            require(digest==row.root,"rebuilt a different old radix owner")
        for table,c in restore:table.put(c,seq,digest)
        return digest

    def open(self,seq,slots,root):
        if self.targets:
            value=self.enter(seq,seq,slots,0,len(self.layout),self.targets,head=True)
            require(value==root and len(self.found)==sum(y<slots for y in self.targets),
                    "wrong old radix head or missing prior issuing row")
        if self.writing:
            return [bytes(self.meta),bytes(self.words.tags),bytes(self.words.literals)]
        self.meta.done()
        self.words.tags.done()
        self.words.literals.done()

    def apply(self,seq,slots,root):
        for y in self.targets:
            seq+=1
            slots=max(slots,y+1)
            active=len(digit_layout(slots,self.profile))
            cols=[]
            writers=[]
            for j,(z,b) in enumerate(self.layout):
                key=z,y>>(z+b)
                if key not in self.tables:
                    # No preceding row in this entire target prefix. Its whole table starts empty.
                    self.tables[key]=Table(b)
                table=self.tables[key]
                c=digit(y,z,b)
                if j<active:cols.append(table.masked(c))
                writers.append((table,c))
            root=row_hash(seq,y,slots,self.changes[y][1],vector_root(cols,COL))
            for table,c in writers:table.put(c,seq,root)
        return seq,slots,root


def prove_frontier(writer,changes):
    head=writer.last
    require(head is not None and head.seq+len(changes)<LIMIT,"invalid frame length")
    return Frontier(writer.profile,changes,head.slots,writer,None).open(head.seq,head.slots,head.root)


def verify_frontier(seq,slots,root,changes,profile,packet):
    require(natural(seq) and natural(slots) and 1<=slots<=seq and seq+len(changes)<LIMIT and word(root),
            "invalid old state for batch")
    bridge=Frontier(profile,changes,slots,None,packet)
    bridge.open(seq,slots,root)
    return bridge.apply(seq,slots,root)


def publish(owner,end,groups):
    old=owner.writer.last
    hints=owner.old_hints(groups)
    changes=assignments(old.slots,owner.ends[-1],end,groups,hints)
    proof=prove_frontier(owner.writer,changes)
    return owner.publish(end,groups),[hints,proof]


def verify(seq,slots,root,old_end,end,groups,profile,packet):
    require(isinstance(packet,(list,tuple)) and len(packet)==2,"incorrect batch frame")
    entries,frontier=packet
    changes=assignments(slots,old_end,end,groups,entries)
    return verify_frontier(seq,slots,root,changes,profile,frontier)
