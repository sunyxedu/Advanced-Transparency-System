"""Simultaneously publish changed dense slots using compressed branch and unary-path tokens."""

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass

from batch_spine_clocks import Clocks, SortedBatch
import batch_spine_live as live
from batch_spine_hashes import (BRANCH, COL, LEAF, NIL, SPINE_EXIT, SPINE_THROUGH, TAB, Head,
    column_shape, directory, empty, fork, join, layout_for, leaf, recover_columns, recover_table,
    require, spine, table_cut, uint, word)


def normalize(changes, old_slots):
    entries = list(changes.items() if isinstance(changes,Mapping) else changes)
    for key, value in entries:
        require(uint(key) and word(value), "invalid state write")
    if any(a[0] > b[0] for a,b in zip(entries,entries[1:])):
        # With g writes and a w-bit slot, at most ceil(w/log(g)) stable passes.
        width = max(1,(len(entries)-1).bit_length())
        mask = (1 << width) - 1
        for low in range(0,max(x[0] for x in entries).bit_length(),width):
            buckets = [[] for _ in range(mask+1)]
            for item in entries:
                buckets[(item[0] >> low) & mask].append(item)
            entries = [item for bucket in buckets for item in bucket]
    require(all(a[0]<b[0] for a,b in zip(entries,entries[1:])), "duplicate state write")
    slots = max(old_slots,entries[-1][0]+1) if entries else old_slots
    require(uint(slots) and sum(k>=old_slots for k,_ in entries)==slots-old_slots,"non-dense slot birth")
    return entries,slots


@dataclass(slots=True)
class Change:
    top:int
    sample:int
    body:bytes|None
    children:list


def change_tree(entries, layout):
    """Cartesian-stack construction on mixed-digit LCPs, linear after ordering."""
    tops = [z+b for z,b in layout for _ in range(b)]
    first,body=entries[0]
    root=Change(0,first,body,[])
    path=[]
    previous=first
    for slot,body in entries[1:]:
        at=tops[(slot^previous).bit_length()-1]
        current=Change(0,slot,body,[])
        while path and path[-1].top<at:
            path.pop()
        if path and path[-1].top==at:
            path[-1].children.append(current)
        else:
            old=path[-1].children[-1] if path else root
            parent=Change(at,old.sample,None,[old,current])
            if path:path[-1].children[-1]=parent
            else:root=parent
            path.append(parent)
        previous=slot
    return root


class Table:
    def __init__(self,bits):
        self.bits=bits
        self.size=1<<bits
        self.nodes={}

    def subroot(self,start,size):
        return self.nodes.get((self.size+start)//size,empty(size.bit_length()-1))

    def masked(self, child, combine):
        return recover_table(self.bits,{child:NIL},table_cut(self.bits,[child],self.subroot),combine)

    def replace(self, changes, combine):
        affected=set()
        for child,value in changes.items():
            node=self.size+child
            self.nodes[node]=value
            affected.add(node)
        height=0
        while 1 not in affected:
            affected={node//2 for node in affected}
            for node in affected:
                self.nodes[node]=combine(TAB,self.nodes.get(2*node,empty(height)),
                                         self.nodes.get(2*node+1,empty(height)))
            height+=1
        return self.nodes[1]


@dataclass(frozen=True,slots=True)
class Token:
    kind:int
    epoch:int
    top:int
    bottom:int
    coordinate:int
    value:bytes
    child:bytes=NIL


class History:
    def __init__(self,profile=1,sentinel=None,*,custody=True):
        base=Head(0,0,profile,NIL)
        self.profile=profile
        self.heads=[]
        self.ends=[]
        self.work=[]
        self.tokens={}
        self.owners={}
        self.table={}
        self.clocks=Clocks(profile=profile)
        self.batches=[]
        self.events=[]
        self.custody=custody
        self.live_owner={}
        self.live_columns={}
        self._build(base,0,[] if sentinel is None else [(0,sentinel)])

    def publish(self,changes):
        old=self.heads[-1]
        require(uint(old.epoch+1),"exhausted publication counter")
        return self._build(old,old.epoch+1,changes)

    def _build(self,old,epoch,changes):
        entries,slots=normalize(changes,old.slots)
        work=Counter(head=1)
        def combine(tag,l,r):
            work["table" if tag==TAB else "directory"]+=1
            return join(tag,l,r)
        masks={}
        if entries:
            layout,bounds=layout_for(slots,self.profile)
            indices={z:i for i,z in enumerate(bounds)}
            old_layout,_=layout_for(old.slots,self.profile)
            retire={}
            def own(top,prefix,now):
                if not self.custody:return
                before=self.live_owner.get((top,prefix))
                if before is not None:
                    prior=self.tokens[before]
                    if prior.kind==SPINE_EXIT:
                        limit=indices[top]-indices[prior.bottom]-1
                        require(limit>=0,"invalid previous unary-path owner")
                        retire[before]=min(retire.get(before,limit),limit)
                self.live_owner[top,prefix]=now
            def bank(z,b,prefix):
                table=self.table.get((z,prefix))
                if table is None:
                    table=Table(b);self.table[z,prefix]=table
                return table
            for z,b in layout[len(old_layout):]:
                if old.slots:
                    bank(z,b,0).replace({0:old.token},combine)

            def build(top,node,mask):
                slot=node.sample
                mask|=1<<top
                if top>node.top:
                    bottom=node.top
                    levels=layout[indices[bottom]:indices[top]]
                    sections=[]
                    tables=[]
                    for z,b in levels:
                        table=bank(z,b,slot>>(z+b))
                        c=(slot>>z)&((1<<b)-1)
                        sections.append(table.masked(c,combine));tables.append((z,c,table))
                    child=build(bottom,node,mask)
                    node_cache=live.build(sections,combine) if self.custody else None
                    if node_cache is None:
                        columns,_=directory(column_shape(len(sections)),sections,combine)
                    else:
                        columns=node_cache.value
                    value=spine(epoch,top,bottom,slot,child,columns)
                    token=Token(SPINE_EXIT,epoch,top,bottom,slot,columns,child)
                    for z,c,table in tables:
                        table.replace({c:child if z==bottom else value},combine)
                        group_top=bounds[indices[z]+1]
                        own(group_top,slot>>group_top,value)
                    if node_cache is not None:
                        self.live_columns[value]=(node_cache,len(sections),len(sections))
                    work["spine"]+=1
                elif top==0:
                    value=leaf(epoch,slot,node.body)
                    token=Token(LEAF,epoch,0,0,slot,node.body)
                    masks[slot]=mask
                    own(0,slot,value)
                    work["leaf"]+=1
                else:
                    z,b=layout[indices[top]-1]
                    parts={(kid.sample>>z)&((1<<b)-1):build(z,kid,mask) for kid in node.children}
                    require(len(parts)==len(node.children) and len(parts)>=2,"invalid compact fan")
                    prefix=slot>>top
                    table=bank(z,b,prefix).replace(parts,combine)
                    value=fork(epoch,top,prefix,table)
                    token=Token(BRANCH,epoch,top,z,prefix,table)
                    own(top,prefix,value)
                    work["branch"]+=1
                self.tokens[value]=token
                self.owners[epoch,top,slot>>top]=value
                return value

            token=build(bounds[-1],change_tree(entries,layout),0)
            for old_token,limit in retire.items():
                node,size,old_limit=self.live_columns[old_token]
                require(limit<old_limit,"inconsistent previous unary-path cutoff")
                if limit:
                    live.clip(node,size,limit)
                    self.live_columns[old_token]=(node,size,limit)
                else:
                    del self.live_columns[old_token]
            for slot,_ in entries:
                self.events.append((epoch,slot,masks[slot]))
        else:
            token=old.token
        head=Head(epoch,slots,self.profile,token)
        batch=tuple(k for k,_ in entries)
        self.clocks.append(batch)
        self.batches.append(SortedBatch(batch))
        self.heads.append(head);self.ends.append(len(self.events));self.work.append(dict(work))
        return head

    def representative(self,epoch,z,group):
        """Last batch in this spatial prefix, followed by its proper token owner."""
        if epoch<0:
            return NIL
        head=self.heads[epoch]
        if group<<z >= head.slots:
            return NIL
        owner=self.clocks.previous(epoch,z,group)
        if owner is None:return NIL
        chosen=self.batches[owner].witness(z,group)
        require(chosen is not None,"wrong last publication for child prefix")
        start=self.ends[owner-1] if owner else 0
        _,slot,mask=self.events[start+chosen]
        above=(mask>>z)<<z
        top=(above&-above).bit_length()-1 if above else mask.bit_length()-1
        return self.owners[owner,top,slot>>top]

    def cells(self,epoch,z,b,prefix,masked=None):
        return [NIL if c==masked else self.representative(epoch,z,(prefix<<b)+c) for c in range(1<<b)]

    def material(self,token,j,layout):
        z,b=layout[j]
        if token.kind==BRANCH:
            return self.cells(token.epoch,z,b,token.coordinate)
        sample=token.coordinate
        return self.cells(token.epoch-1,z,b,sample>>(z+b),(sample>>z)&((1<<b)-1))

    def open(self,epoch,slot):
        require(uint(epoch) and epoch<len(self.heads) and uint(slot),"invalid historical request")
        head=self.heads[epoch]
        if slot>=head.slots:
            return []
        layout,bounds=layout_for(head.slots,self.profile)
        idx={z:i for i,z in enumerate(bounds)}
        bit_level=[j for j,(_,b) in enumerate(layout) for _ in range(b)]
        actual=head.token
        result=[]
        while actual!=NIL:
            t=self.tokens[actual]
            if t.kind==LEAF:
                require(slot==t.coordinate,"wrong terminal slot")
                result.append([LEAF,t.epoch,slot,t.value]);return result
            if t.kind==BRANCH:
                j=idx[t.top]-1;z,b=layout[j]
                cells=self.material(t,j,layout);tree=table_tree(cells)
                require(tree[1]==t.value,"wrong historical fork reconstruction")
                c=(slot>>z)&((1<<b)-1)
                result.append([BRANCH,t.epoch,t.top,t.coordinate,cell_path(tree,b,c)])
                actual=cells[c];continue
            mismatch=(t.coordinate^slot).bit_length()
            if mismatch<=t.bottom:
                result.append([SPINE_THROUGH,t.epoch,t.top,t.bottom,t.coordinate,t.value])
                actual=t.child;continue
            j=bit_level[mismatch-1];z,b=layout[j];selected=j-idx[t.bottom]
            sections=[]
            for integer in range(idx[t.bottom],idx[t.top]):
                cells=self.material(t,integer,layout);tree=table_tree(cells)
                sections.append(tree[1])
                if integer==j:
                    c=(slot>>z)&((1<<b)-1)
                    side=cell_path(tree,b,c);actual=cells[c]
            digest,proof=directory(column_shape(len(sections)),sections,join,[selected])
            require(digest==t.value,"wrong historical unary-path catalogue")
            result.append([SPINE_EXIT,t.epoch,t.top,t.bottom,t.coordinate,t.child,proof,side])
        raise ValueError("allocated slot reached an empty representative")


def table_tree(cells):
    n=len(cells);tree=[NIL]*n+cells
    for i in range(n-1,0,-1):
        tree[i]=join(TAB,tree[2*i],tree[2*i+1])
    return tree


def cell_path(tree,bits,child):
    size=1<<bits
    return table_cut(bits,[child],lambda start,n:tree[(size+start)//n])


def read(head,slot,proof):
    require(isinstance(head,Head) and uint(slot) and isinstance(proof,(tuple,list)),"invalid proof input")
    if slot>=head.slots:
        require(not proof,"surplus numerical absence proof");return None
    layout,bounds=layout_for(head.slots,head.profile);idx={z:i for i,z in enumerate(bounds)}
    bit_level=[j for j,(_,b) in enumerate(layout) for _ in range(b)]
    require(1<=len(proof)<=len(layout)+1,"incorrect token count")
    entry=bounds[-1];prev=head.epoch;relation="at_most";frames=[];body=None
    for at,item in enumerate(proof):
        require(isinstance(item,(tuple,list)) and len(item)>=4 and uint(item[0]) and uint(item[1]),"malformed token")
        kind,e=item[:2]
        require((e==prev if relation=="equal" else e<prev if relation=="less" else e<=prev),"invalid token epoch")
        prev=e;relation="at_most"
        if kind==LEAF:
            require(len(item)==4 and at+1==len(proof) and entry==0 and item[2]==slot and
                    uint(item[2]) and word(item[3]),"unlicensed terminal state")
            body=item[3];frames.append((kind,e,slot,body));continue
        top,coordinate=(item[2],item[3]) if kind==BRANCH else (item[2],item[4] if len(item)>4 else None)
        require(uint(top) and top in idx and top>0 and uint(coordinate),"invalid token scope")
        if top<entry:
            require(slot>>top==0 and (coordinate==0 if kind==BRANCH else coordinate>>top==0),
                    "invalid implicit zero extension")
            entry=top
        if kind==BRANCH:
            require(len(item)==5 and top==entry and coordinate==slot>>top,"wrong fork prefix")
            z,b=layout[idx[top]-1];c=(slot>>z)&((1<<b)-1)
            frames.append((kind,e,top,coordinate,b,c,item[4]));entry=z
        else:
            bottom=item[3]
            require(kind in (SPINE_EXIT,SPINE_THROUGH) and uint(bottom) and bottom in idx and
                    bottom<entry<=top and coordinate<head.slots and coordinate>>entry==slot>>entry,"wrong unary path scope")
            mismatch=(coordinate^slot).bit_length()
            if kind==SPINE_THROUGH:
                require(len(item)==6 and mismatch<=bottom and word(item[5]),"incorrect bottom continuation")
                frames.append((kind,e,top,bottom,coordinate,item[5]));entry=bottom;relation="equal"
            else:
                require(len(item)==8 and mismatch>bottom and word(item[5]),"incorrect historical exit")
                j=bit_level[mismatch-1];z,b=layout[j];c=(slot>>z)&((1<<b)-1)
                frames.append((kind,e,top,bottom,coordinate,item[5],idx[top]-idx[bottom],j-idx[bottom],b,c,item[6],item[7]))
                entry=z;relation="less"
    require(word(body),"missing real slot leaf")
    current=NIL
    for f in reversed(frames):
        kind,e=f[:2]
        if kind==LEAF:
            current=leaf(e,f[2],f[3])
        elif kind==BRANCH:
            _,_,top,prefix,b,c,path=f
            current=fork(e,top,prefix,recover_table(b,{c:current},path))
        elif kind==SPINE_THROUGH:
            _,_,top,bottom,sample,columns=f
            current=spine(e,top,bottom,sample,current,columns)
        else:
            _,_,top,bottom,sample,child,n,j,b,c,cp,tp=f
            table=recover_table(b,{c:current},tp)
            columns=recover_columns(column_shape(n),{j:table},cp)
            current=spine(e,top,bottom,sample,child,columns)
    require(current==head.token,"proof does not match the issued historical token")
    return body
