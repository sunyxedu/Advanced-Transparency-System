"""Authenticate a simultaneous changed-slot frame from just the previous licensed Head."""

from collections import Counter
from dataclasses import dataclass

from batch_spine_hashes import (BRANCH, COL, LEAF, NIL, SPINE_EXIT, TAB, Head, column_shape, directory,
    empty, fork, join, layout_for, leaf, recover_columns, recover_table, require, spine, table_cut, uint, word)
from batch_spine_history import Token, change_tree, normalize, table_tree
from batch_spine_live import open_cut


def header(t):
    if t.kind==LEAF:
        return [LEAF,t.epoch,t.coordinate,t.value]
    if t.kind==BRANCH:
        return [BRANCH,t.epoch,t.top,t.coordinate,t.value]
    return [SPINE_EXIT,t.epoch,t.top,t.bottom,t.coordinate,t.child,t.value]


class Attest:
    def __init__(self,history):
        self.history=history
        self.proof=[[],[],[]]

    def token(self,digest):
        t=self.history.tokens[digest]
        self.proof[0].append(header(t))
        return t

    def table(self,t,j,layout,indices):
        cells=self.history.material(t,j,layout)
        tree=table_tree(cells)
        _,b=layout[j]
        values=[cells[i] for i in indices]
        proof=table_cut(b,indices,lambda a,n:tree[((1<<b)+a)//n])
        self.proof[1].append([values,proof])
        return dict(zip(indices,values,strict=True)),proof

    def columns(self,t,layout,start,end,selected):
        values=[table_tree(self.history.material(t,j,layout))[1] for j in range(start,end)]
        _,out=directory(column_shape(end-start),values,join,selected)
        self.proof[2].append(out)
        return out

    def done(self):
        pass


class LiveAttest(Attest):
    def table(self,t,j,layout,indices):
        z,b=layout[j]
        prefix=t.coordinate if t.kind==BRANCH else t.coordinate>>(z+b)
        key=(t.epoch,t.top,t.coordinate if t.kind==BRANCH else t.coordinate>>t.top)
        require(self.history.live_owner[z+b,prefix]==self.history.owners[key],"different live prefix owner")
        table=self.history.table[z,prefix]
        masked=None if t.kind==BRANCH else (t.coordinate>>z)&((1<<b)-1)
        require(masked is None or masked in indices,"old own direction missing in exposed cut")
        known={c:NIL if c==masked else table.subroot(c,1) for c in indices}
        sides=table_cut(b,indices,table.subroot)
        self.proof[1].append([list(known.values()),sides])
        return known,sides

    def columns(self,t,layout,start,end,selected):
        digest=self.history.owners[t.epoch,t.top,t.coordinate>>t.top]
        root,size,limit=self.history.live_columns[digest]
        require(size==end-start and max(selected)<limit,"spine no longer owns the selected columns")
        out=open_cut(root,size,selected)
        self.proof[2].append(out)
        return out


class Check:
    def __init__(self,proof):
        require(isinstance(proof,(list,tuple)) and len(proof)==3 and
                all(isinstance(x,(list,tuple)) for x in proof),"invalid transition streams")
        self.streams=[iter(s) for s in proof]

    def token(self,digest):
        a=next(self.streams[0],None)
        require(isinstance(a,(list,tuple)) and len(a)>=4 and uint(a[0]) and uint(a[1]),"missing old token")
        k,e=a[:2]
        if k==LEAF:
            require(len(a)==4 and uint(a[2]) and word(a[3]),"invalid old leaf")
            t=Token(k,e,0,0,a[2],a[3]);actual=leaf(e,a[2],a[3])
        elif k==BRANCH:
            require(len(a)==5 and uint(a[2]) and a[2]>0 and uint(a[3]) and word(a[4]),"invalid old fork")
            t=Token(k,e,a[2],0,a[3],a[4]);actual=fork(e,a[2],a[3],a[4])
        else:
            require(k==SPINE_EXIT and len(a)==7 and all(uint(v) for v in a[2:5]) and a[3]<a[2]
                    and word(a[5]) and word(a[6]),"invalid old unary segment")
            t=Token(k,e,a[2],a[3],a[4],a[6],a[5]);actual=spine(e,a[2],a[3],a[4],a[5],a[6])
        require(actual==digest,"different committed old token")
        return t

    def table(self,t,j,layout,indices):
        data=next(self.streams[1],None)
        require(isinstance(data,(list,tuple)) and len(data)==2 and
                all(isinstance(v,(list,tuple)) for v in data),"missing certified cell cut")
        values,sides=data
        require(len(values)==len(indices) and all(word(v) for v in values) and all(word(v) for v in sides),
                "invalid old cell values")
        return dict(zip(indices,values,strict=True)),sides

    def columns(self,t,layout,start,end,selected):
        proof=next(self.streams[2],None)
        require(isinstance(proof,(list,tuple)) and all(word(v) for v in proof),"missing old level directory")
        return proof

    def done(self):
        sentinel=object()
        require(all(next(it,sentinel) is sentinel for it in self.streams),"unused old native evidence")


@dataclass(slots=True)
class Patch:
    bits:int
    values:dict
    sides:list

    def root(self,changes,combine):
        require(self.values.keys()>=changes.keys(),"unopened changed cell")
        return recover_table(self.bits,{**self.values,**changes},self.sides,combine)


def supports(entries,layout):
    """Visit each distinct affected child prefix once despite coincident raw updates."""
    out={}
    previous=None
    for slot,_ in entries:
        bound=layout[-1][0]+layout[-1][1] if previous is None else (previous^slot).bit_length()
        for z,b in layout:
            if z>=bound:break
            p=slot>>(z+b)
            out.setdefault((z+b,p),[]).append((slot>>z)&((1<<b)-1))
        previous=slot
    return out


def perform(old,changes,data):
    require(isinstance(old,Head) and uint(old.epoch+1),"invalid transition origin")
    entries,slots=normalize(changes,old.slots)
    work=Counter(head=1)
    def combine(tag,a,b):
        work["table" if tag==TAB else "directory"]+=1
        return join(tag,a,b)
    if not entries:
        data.done()
        return Head(old.epoch+1,slots,old.profile,old.token),{},dict(work)
    layout,bounds=layout_for(slots,old.profile)
    idx={z:i for i,z in enumerate(bounds)}
    touches=supports(entries,layout)
    cuts={}
    prior={}

    def fixed(top,prefix,ref=NIL):
        z,b=layout[idx[top]-1];ids=touches[top,prefix]
        keys=sorted(set(ids)|({0} if ref!=NIL else set()))
        values={c:ref if c==0 else NIL for c in keys}
        sides=table_cut(b,keys,lambda start,n:empty(n.bit_length()-1))
        cuts[top,prefix]=Patch(b,values,sides)
        return z,b,ids

    def unoccupied(top,prefix):
        require((prefix<<top)>=old.slots,"an allocated old slot is under an empty pointer")
        if not top:
            prior[prefix]=None
            return
        z,b,ids=fixed(top,prefix)
        for c in ids:
            unoccupied(z,(prefix<<b)+c)

    def visit(entry,prefix,ref,epoch,relation):
        if ref==NIL:
            unoccupied(entry,prefix)
            return
        t=data.token(ref)
        work["old_header"]+=1
        require((t.epoch==epoch if relation=="equal" else t.epoch<epoch if relation=="less" else t.epoch<=epoch)
                and t.top in idx,"unlicensed temporal or spatial entrance")
        while t.top<entry:
            actual_prefix=t.coordinate if t.kind==BRANCH else t.coordinate>>t.top
            require(prefix==0 and actual_prefix==0,"invalid implicit capacity extension")
            z,b,ids=fixed(entry,prefix,ref)
            for c in ids:
                if c:unoccupied(z,c)
            if 0 not in ids:return
            entry=z
        if t.kind==LEAF:
            require(entry==0 and t.coordinate==prefix and prefix<old.slots,"wrong old leaf")
            prior[prefix]=t.value
            return
        if t.kind==BRANCH:
            require(t.top==entry and t.coordinate==prefix,"old fork entered at a different prefix")
            j=idx[entry]-1;z,b=layout[j]
            ids=touches[entry,prefix]
            known,sides=data.table(t,j,layout,ids)
            patch=Patch(b,known,sides)
            require(patch.root({},combine)==t.value,"uncertified old fork cells")
            cuts[entry,prefix]=patch
            for c in ids:
                visit(z,(prefix<<b)+c,known[c],t.epoch,"at_most")
            return
        require(t.bottom in idx and t.bottom<entry<=t.top and t.coordinate<old.slots and
                t.coordinate>>entry==prefix,"wrong offset into old unary segment")
        selected={}
        exits=[]
        through=True
        for j in range(idx[entry]-1,idx[t.bottom]-1,-1):
            z,b=layout[j];top=z+b;p=t.coordinate>>top;own=(t.coordinate>>z)&((1<<b)-1)
            ids=touches[top,p]
            keys=sorted(set(ids)|{own})
            known,sides=data.table(t,j,layout,keys)
            require(known[own]==NIL,"old path direction must be masked")
            selected[j-idx[t.bottom]]=recover_table(b,known,sides,combine)
            actual={**known,own:t.child if z==t.bottom else ref}
            cuts[top,p]=Patch(b,actual,sides)
            for c in ids:
                if c!=own:exits.append((z,(p<<b)+c,known[c]))
            if own not in ids:
                through=False;break
        n=idx[t.top]-idx[t.bottom]
        outside=data.columns(t,layout,idx[t.bottom],idx[t.top],selected)
        require(recover_columns(column_shape(n),selected,outside,combine)==t.value,"uncertified old unary columns")
        for z,p,child in exits:
            visit(z,p,child,t.epoch,"less")
        if through:
            visit(t.bottom,t.coordinate>>t.bottom,t.child,t.epoch,"equal")

    visit(bounds[-1],0,old.token,old.epoch,"at_most")
    data.done()
    require(prior.keys()=={k for k,_ in entries} and cuts.keys()==touches.keys(),"incomplete old state coverage")
    epoch=old.epoch+1
    def new(top,node):
        slot=node.sample
        if top>node.top:
            values=[]
            for z,b in layout[idx[node.top]:idx[top]]:
                own=(slot>>z)&((1<<b)-1)
                values.append(cuts[z+b,slot>>(z+b)].root({own:NIL},combine))
            columns,_=directory(column_shape(len(values)),values,combine)
            work["new_header"]+=1
            return spine(epoch,top,node.top,slot,new(node.top,node),columns)
        if not top:
            work["new_header"]+=1
            return leaf(epoch,slot,node.body)
        z,b=layout[idx[top]-1]
        updates={(child.sample>>z)&((1<<b)-1):new(z,child) for child in node.children}
        material=cuts[top,slot>>top].root(updates,combine)
        work["new_header"]+=1
        return fork(epoch,top,slot>>top,material)
    token=new(bounds[-1],change_tree(entries,layout))
    return Head(epoch,slots,old.profile,token),prior,dict(work)


def make(history,epoch,changes,*,live=None):
    require(uint(epoch) and epoch<len(history.heads),"unknown historical prior")
    possible=epoch+1==len(history.heads) and getattr(history,"custody",False)
    require(live is not True or possible,"live custody only covers its current release")
    data=LiveAttest(history) if possible and live is not False else Attest(history)
    perform(history.heads[epoch],changes,data)
    return data.proof


def verify(old,changes,proof):
    return perform(old,changes,Check(proof))
