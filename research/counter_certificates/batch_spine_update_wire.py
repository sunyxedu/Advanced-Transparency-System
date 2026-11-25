"""Serialize old-frame cuts bottom-up, deriving old leaf, child, table and path hashes from paid openings."""

from bisect import bisect_left

from backward_radix_joint import Words
from batch_spine_hashes import (BRANCH,COL,LEAF,NIL,SPINE_EXIT,Head,column_shape,column_split,empty,fork,
                                 layout_for,leaf,recover_columns,recover_table,require,spine,uint,word)
from batch_spine_history import normalize
from batch_spine_transition import supports
from compact_manifest_projection import natural as take_int
from ct_semantic_index import varint
from monotone_graph import Reader


def outside(n,keys,columns=False):
    ids=tuple(sorted(keys))
    sides=[]
    def walk(a,w,lo,hi,tail):
        if lo==hi:sides.append((a,w))
        elif w>1:
            k,rest=column_split(a,w,tail) if columns else (w//2,False)
            mid=bisect_left(ids,a+k,lo,hi)
            walk(a,k,lo,mid,False);walk(a+k,w-k,mid,hi,rest)
    walk(0,n,0,len(ids),columns)
    return sides


class Codec:
    def __init__(self,head,changes,proof,wire):
        self.head=head
        self.changes=changes
        entries,slots=normalize(((s,b) for s,(_,b) in changes.items()),head.slots)
        self.layout,self.bounds=layout_for(slots,head.profile)
        self.idx={z:i for i,z in enumerate(self.bounds)}
        self.touches=supports(entries,self.layout) if entries else {}
        self.writing=proof is not None
        self.native=[[],[],[]]
        if self.writing:
            require(isinstance(proof,(list,tuple)) and len(proof)==3,"invalid native proof to compact")
            self.src=[iter(v) for v in proof]
            self.meta=bytearray();self.words=Words()
        else:
            require(isinstance(wire,(list,tuple)) and len(wire)==3 and all(type(v) is bytes for v in wire),
                    "invalid compact update")
            self.meta=Reader(wire[0])
            self.words=Words(wire[1],wire[2])
        for h in range(max((b for _,b in self.layout),default=0)+1):self.words.remember(empty(h))

    def integer(self,v=None):
        if self.writing:
            self.meta.extend(varint(v))
            return v
        return take_int(self.meta)

    def record(self,stream):
        place=len(self.native[stream])
        self.native[stream].append(None)
        value=next(self.src[stream],None) if self.writing else None
        require(not self.writing or isinstance(value,(tuple,list)),"missing original proof item")
        return place,value

    def put(self,stream,i,value,old):
        if self.writing:require(value==list(old),"different expanded original proof item")
        self.native[stream][i]=value

    def pieces(self,n,keys,source,*,base=None,z=0,columns=False):
        coords=outside(n,keys,columns)
        if self.writing:require(len(source)==len(coords),"wrong native boundary cardinality")
        out=[]
        for i,(a,w) in enumerate(coords):
            unreachable=base is not None and (base+a)<<z>=self.head.slots
            if unreachable:x=self.words.remember(empty(w.bit_length()-1))
            else:x=self.words.get(source[i] if self.writing else None)
            out.append(x)
        return out

    def enter(self,entry,prefix,parent_epoch,relation):
        if prefix<<entry>=self.head.slots:return NIL
        pos,r=self.record(0)
        kind=self.integer(r[0] if r else None)
        require(kind in (LEAF,BRANCH,SPINE_EXIT),"bad old token type")
        epoch=(parent_epoch if relation=='equal' else
               parent_epoch-self.integer(parent_epoch-r[1] if r else None))
        require(0<=epoch<=parent_epoch and (relation!='less' or epoch<parent_epoch),"bad old token epoch")
        ti=0 if kind==LEAF else self.integer(self.idx[r[2]] if r else None)
        require(ti<len(self.bounds),"invalid old token top")
        top=self.bounds[ti]
        if kind==SPINE_EXIT:
            bi=self.integer(self.idx[r[3]] if r else None)
            sample=self.integer(r[4] if r else None)
            require(bi<ti and sample<self.head.slots,"bad encoded spine")
            bottom=self.bounds[bi]
        stopped=False
        while top<entry:
            require(prefix==0,"invalid zero extension")
            z,_=self.layout[self.idx[entry]-1]
            if 0 not in self.touches[entry,0]:
                stopped=True;break
            entry=z
        if not stopped:
            require(top==entry if kind!=SPINE_EXIT else bottom<entry<=top and sample>>entry==prefix,
                    "old transition prefix disagreement")
        if kind==LEAF:
            slot=(self.integer(r[2] if r else None) if stopped else prefix)
            supplied=self.changes.get(slot,(None,None))[0]
            if supplied is not None:body=self.words.remember(supplied)
            else:body=self.words.get(r[3] if r else None)
            obj=[kind,epoch,slot,body]
            digest=leaf(epoch,slot,body)
        elif kind==BRANCH:
            p=0 if stopped else prefix
            if stopped:root=self.words.get(r[4] if r else None)
            else:
                z,b=self.layout[ti-1]
                keys=self.touches[top,p]
                i,data=self.record(1)
                sides=self.pieces(1<<b,keys,data[1] if data else None,base=p<<b,z=z)
                vs={c:self.enter(z,(p<<b)+c,epoch,'at_most') for c in keys}
                root=recover_table(b,vs,sides)
                self.put(1,i,[list(vs.values()),sides],data)
            obj=[kind,epoch,top,p,root];digest=fork(epoch,top,p,root)
        else:
            if stopped:
                child=self.words.get(r[5] if r else None)
                cols=self.words.get(r[6] if r else None)
            else:
                tables=[]
                through=True
                for j in range(self.idx[entry]-1,bi-1,-1):
                    z,b=self.layout[j];p=sample>>(z+b);own=(sample>>z)&((1<<b)-1)
                    touched=self.touches[z+b,p]
                    keys=sorted(set(touched)|{own})
                    i,data=self.record(1)
                    sides=self.pieces(1<<b,keys,data[1] if data else None,base=p<<b,z=z)
                    tables.append((j,z,b,p,own,keys,i,data,sides))
                    if own not in touched:through=False;break
                col_i,col_old=self.record(2)
                choices={j-bi for j,*_ in tables}
                frontier=self.pieces(ti-bi,choices,col_old,columns=True)
                selected={}
                for j,z,b,p,own,keys,row_i,data,sides in tables:
                    vals={c:NIL if c==own else self.enter(z,(p<<b)+c,epoch,'less') for c in keys}
                    selected[j-bi]=recover_table(b,vals,sides)
                    self.put(1,row_i,[list(vals.values()),sides],data)
                self.put(2,col_i,frontier,col_old)
                child=self.enter(bottom,sample>>bottom,epoch,'equal') if through else self.words.get(r[5] if r else None)
                cols=recover_columns(column_shape(ti-bi),selected,frontier)
            obj=[kind,epoch,top,bottom,sample,child,cols]
            digest=spine(epoch,top,bottom,sample,child,cols)
        self.put(0,pos,obj,r)
        return self.words.remember(digest)

    def run(self):
        if self.changes and self.head.slots:
            require(self.enter(self.bounds[-1],0,self.head.epoch,'at_most')==self.head.token,"wrong compact old head")
        if self.writing:
            require(all(next(source,None) is None for source in self.src),"unused native update fields")
            return [bytes(self.meta),bytes(self.words.tags),bytes(self.words.literals)]
        self.meta.done();self.words.tags.done();self.words.literals.done()
        return self.native


def pack(head,changes,proof):
    require(isinstance(head,Head),"bad old publication")
    return Codec(head,changes,proof,None).run()


def unpack(head,changes,wire):
    require(isinstance(head,Head),"bad old publication")
    return Codec(head,changes,None,wire).run()
