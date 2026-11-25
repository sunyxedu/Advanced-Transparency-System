"""One verified native Merkle cut across all compressed paths for exact old literal questions."""

from bisect import bisect_left,bisect_right

from backward_radix_joint import Words,label
from backward_radix_service import State,check_literal
from batch_spine_hashes import (BRANCH,COL,LEAF,NIL,SPINE_EXIT,TAB,Head,column_split,empty,fork,join,
                                layout_for,leaf,require,spine,uint,word)
from compact_manifest_projection import natural as take_int
from ct_semantic_index import varint
from monotone_graph import Reader


class Cut:
    def __init__(self,head,states,store,parts):
        self.head=head
        self.states=states
        self.layout,self.bounds=layout_for(head.slots,head.profile)
        self.level={z:i for i,z in enumerate(self.bounds)}
        self.digit_of=[j for j,(_,b) in enumerate(self.layout) for _ in range(b)]
        self.store=store
        self.writing=store is not None
        if self.writing:
            self.meta=bytearray()
            self.words=Words()
        else:
            require(isinstance(parts,(list,tuple)) and len(parts)==3 and all(type(s) is bytes for s in parts),
                    "invalid joint token stream")
            self.meta=Reader(parts[0])
            self.words=Words(parts[1],parts[2])
        for h in range(max((b for _,b in self.layout),default=0)+1):self.words.remember(empty(h))
        for data in states.values():
            self.words.remember(data.post)
            self.words.remember(data.digest())

    def integer(self,value=None):
        if self.writing:
            self.meta.extend(varint(value))
            return value
        return take_int(self.meta)

    def authenticated_cut(self,domain,n,opened,private=None,implicit=None):
        """All selected leaves already have independently reconstructed values."""
        which=sorted(opened)
        def walk(start,w,lo,hi,tail):
            if lo==hi:
                free=implicit(start,w) if implicit is not None else None
                return self.words.remember(free) if free is not None else self.words.get(
                    private(start,w,tail) if self.writing else None)
            if w==1:return opened[start]
            k,rest=(column_split(start,w,tail) if domain==COL else (w//2,False))
            mid=bisect_left(which,start+k,lo,hi)
            return self.words.remember(join(domain,walk(start,k,lo,mid,False),walk(start+k,w-k,mid,hi,rest)))
        return walk(0,n,0,len(which),domain==COL)

    def table(self,z,b,prefix,opened,values,masked=None):
        def implicit(start,w):
            # The final issued high-water mark is public. A clipped prior head can have still more empties.
            base=(prefix<<b)+start
            used=max(0,min(w,((self.head.slots-1)>>z)-base+1))
            if masked is not None and start<=masked<start+used:used-=1
            return empty(w.bit_length()-1) if not used else None
        def private(a,n,_tail):
            if n==1:return values[a]
            return join(TAB,private(a,n//2,False),private(a+n//2,n//2,False))
        return self.authenticated_cut(TAB,1<<b,opened,private,implicit)

    def token(self,ref,targets,entry,previous,relation):
        t=self.store.tokens[ref] if self.writing else None
        kind=self.integer(t.kind if t else None)
        e=previous if relation=='equal' else previous-self.integer(previous-t.epoch if t else None)
        require(0<=e<=previous and (relation!='less' or e<previous),"incorrect historical token chronology")
        if kind==LEAF:
            require(entry==0 and len(targets)==1,"bad terminal depth")
            s=targets[0]
            value=leaf(e,s,self.states[s].digest())
        else:
            require(kind in (BRANCH,SPINE_EXIT) and entry>0,"unknown historical token")
            ix=self.integer(self.level[t.top] if t else None)
            require(0<ix<len(self.bounds),"invalid historical token height")
            top=self.bounds[ix]
            if top<entry:
                require(targets[-1]>>top==0,"wrong empty extension")
                entry=top
            if kind==BRANCH:
                require(top==entry,"a fork must cover the entered prefix exactly")
                z,b=self.layout[ix-1]
                prefix=targets[0]>>top
                require(targets[-1]>>top==prefix,"disjoint requests at one fork")
                groups={}
                for s in targets:groups.setdefault((s>>z)&((1<<b)-1),[]).append(s)
                cells=self.store.material(t,ix-1,self.layout) if self.writing else None
                known={c:self.token(cells[c] if cells else None,asks,z,e,'at_most') for c,asks in groups.items()}
                value=fork(e,top,prefix,self.table(z,b,prefix,known,cells))
            else:
                low=self.integer(self.level[t.bottom] if t else None)
                require(low<ix and self.bounds[low]<entry,"invalid compressed path bounds")
                bottom=self.bounds[low]
                sample=self.integer(t.coordinate if t else None)
                require(sample<self.head.slots and sample>>entry==targets[0]>>entry==targets[-1]>>entry,
                        "bad clipped path prefix")
                through=[]
                exits={}
                for s in targets:
                    bits=(sample^s).bit_length()
                    if bits<=bottom:
                        through.append(s)
                    else:
                        j=self.digit_of[bits-1];z,b=self.layout[j]
                        exits.setdefault(j,{}).setdefault((s>>z)&((1<<b)-1),[]).append(s)
                child=self.token(t.child if t else None,through,bottom,e,'equal') if through else self.words.get(
                    t.child if t else None)
                if not exits:cols=self.words.get(t.value if t else None)
                else:
                    known={}
                    for j,groups in sorted(exits.items()):
                        z,b=self.layout[j]
                        possible=self.store.material(t,j,self.layout) if self.writing else None
                        sub={c:self.token(possible[c] if possible else None,qs,z,e,'less') for c,qs in groups.items()}
                        known[j-low]=self.table(z,b,sample>>(z+b),sub,possible,(sample>>z)&((1<<b)-1))
                    def private(a,n,tail):
                        if n==1:
                            j=low+a
                            vs=self.store.material(t,j,self.layout)
                            def fold(start,w):
                                if w==1:return vs[start]
                                return join(TAB,fold(start,w//2),fold(start+w//2,w//2))
                            return fold(0,len(vs))
                        k,rest=column_split(a,n,tail)
                        return join(COL,private(a,k,False),private(a+k,n-k,rest))
                    cols=self.authenticated_cut(COL,ix-low,known,private)
                value=spine(e,top,bottom,sample,child,cols)
        if self.writing:require(value==ref,"private locator or token preimage differs from the published tree")
        return self.words.remember(value)

    def run(self):
        targets=sorted(self.states)
        require(targets and targets[-1]<self.head.slots,"terminal outside allocated semantic state")
        root=self.token(self.head.token,targets,self.bounds[-1],self.head.epoch,'at_most')
        require(root==self.head.token,"different historical batch root")
        if self.writing:return [bytes(self.meta),bytes(self.words.tags),bytes(self.words.literals)]
        self.meta.done();self.words.tags.done();self.words.literals.done()


def make(archive,epoch,names):
    require(names and all(type(k) is bytes for k in names),"missing literal queries")
    slots=sorted({archive.target(epoch,k) for k in names})
    states={s:archive.state_at(epoch,s) for s in slots}
    head=archive.history.heads[epoch]
    return [[[s,v.wire()] for s,v in states.items()],*Cut(head,states,archive.history,None).run()]


def read(head,names,packet):
    require(isinstance(head,Head) and names and all(type(k) is bytes for k in names)
            and isinstance(packet,(tuple,list)) and len(packet)==4,"bad simultaneous literal query")
    terminals,*parts=packet
    require(isinstance(terminals,(tuple,list)) and 0<len(terminals)<=len(names),"bad number of old terminals")
    states={}
    choices={}
    last=-1
    for obj in terminals:
        require(isinstance(obj,(tuple,list)) and len(obj)==2,"bad old slot")
        s,data=obj
        require(uint(s) and s>last and s<head.slots and isinstance(data,(tuple,list)) and len(data)==4,"invalid terminal")
        state=State(*data)
        require(state.name is None or type(state.name) is bytes,"invalid literal name")
        require(state.name not in choices,"duplicate literal terminal")
        states[s]=state
        choices[state.name]=s
        last=s
    names_in_order=sorted(label(k) for k in choices)
    wanted=set();result={}
    for k in names:
        pos=bisect_right(names_in_order,label(k))-1
        require(pos>=0,"missing authentic predecessor")
        present,name=names_in_order[pos]
        s=choices[name if present else None]
        state=states[s]
        actual=check_literal(s,k,state.wire(),state.digest())
        result[k]=actual.post if actual is not None else None
        wanted.add(s)
    require(len(wanted)==len(states),"unrequested terminal payload")
    Cut(head,states,None,parts).run()
    return result


def posting_fields(packet,names,values=None):
    """An already verified original posting opening supplies the matching terminal field."""
    writing=values is None
    ids={k:i for i,k in enumerate(names)}
    terminals=[]
    for s,(k,next_name,count,post) in packet[0]:
        if writing:
            if k in ids:k,post=ids[k],None
            if next_name in ids:next_name=ids[next_name]
        else:
            if type(k) is int:
                require(0<=k<len(names) and post is None and word(values[names[k]]),"missing original posting opening")
                k=names[k];post=values[k]
            if type(next_name) is int:
                require(0<=next_name<len(names),"unknown successor name");next_name=names[next_name]
        terminals.append([s,[k,next_name,count,post]])
    return [terminals,*packet[1:]]
