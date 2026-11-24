"""Syndrome projections on an unchanged, possibly unbalanced historic VIndex Patricia root."""

from collections import Counter,defaultdict
from functools import cache

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from native_cluster_masks import decode_groups,group_words
from native_sibling_syndromes import moments,project,restore
from packed_digit_runs import require
from vindex_external_audit import EMPTY,bit,mpt_join,mpt_leaf,valid_name


class Shape:
    """The grafted full binary shape is public or supplied as an untrusted hint inside hidden components."""
    def __init__(self,forks):
        self.forks=forks
        n=len(forks)
        self.end=[0]*n
        self.right=[0]*n
        self.height=[0]*n
        self.mass=[1]*n
        self.layers=defaultdict(list)
        for i in reversed(range(n)):
            if forks[i]:
                require(i+1<n,'missing original left child')
                r=self.end[i+1]
                require(r<n,'missing original right child')
                self.right[i]=r
                self.end[i]=self.end[r]
                self.height[i]=1+max(self.height[i+1],self.height[r])
                self.mass[i]=self.mass[i+1]+self.mass[r]
            else:
                self.end[i]=i+1
        require(not n or self.end[0]==n,'extra data after original tree')
        for i,h in enumerate(self.height):
            self.layers[h].append(i)


class Original:
    """Only shape and leaf data come from the persistent navigation archive. A full hash bank is optional."""
    def __init__(self,db,epoch):
        root=db._root_id(epoch)
        self.db=db
        self.ids=[]
        self.bits=[]
        todo=[root] if root>=0 else []
        while todo:
            v=todo.pop()
            self.ids.append(v)
            if v<db.j:
                site=db.meta.rank('branch_sites',v)-1
                self.bits.append(db.meta.number('bits',site))
                a,b=db._children(v)
                todo.extend((b,a))
            else:
                self.bits.append(None)
        self.tree=Shape([b is not None for b in self.bits])

    def leaf(self,i):
        k,data=self.db._leaf(self.ids[i])
        return k,data[-1]

    def coverage(self,names):
        require(names and all(map(valid_name,names)),'invalid original name request')
        opened=set()
        for k in names:
            if not self.ids:
                continue
            i=0
            while True:
                opened.add(i)
                b=self.bits[i]
                if b is None:
                    break
                i=self.tree.right[i] if bit(k,b) else i+1
        return opened

    def checks(self,maximum,read_hash):
        """Publication pass over one original cut. Snapshot-rank changes are fully paid on rebuild."""
        require(type(maximum) is int and maximum>=0,'negative missing-leaf budget')
        out=[]
        for h in range(1,max(self.tree.layers,default=0)+1):
            ids=self.tree.layers[h]
            sizes=sorted(self.tree.mass[i] for i in ids)
            cumulative=0
            r=0
            while r<len(sizes) and cumulative+sizes[r]<=maximum:
                cumulative+=sizes[r]
                r+=1
            if len(ids)>65536:
                out.append([])
            else:
                out.append(moments(range(len(ids)),[read_hash(self.ids[i]) for i in ids],r) if r else [])
        return out

    def prove(self,names,maximum,checks,*,direct_hash=None,expand_leaves=False):
        opened=self.coverage(names)
        program=bytearray()
        flags=[]
        holes=[]
        shown_leaves=0
        i=0
        while i<len(self.ids):
            if i not in opened and (not expand_leaves or self.bits[i] is None):
                program.append(0)
                holes.append(i)
                i=self.tree.end[i]
            elif self.bits[i] is not None:
                program.extend(varint(2+self.bits[i]))
                i+=1
            else:
                k,v=self.leaf(i)
                program.extend(b'\1'+varint(len(k))+k+v)
                shown_leaves+=1
                i+=1
        coded=bool(not expand_leaves and holes and checks and self.tree.mass[0]-shown_leaves<=maximum
                   and any(self.tree.forks[i] for i in holes))
        info=Counter(visible_leaves=shown_leaves,hidden_frontiers=len(holes))
        @cache
        def ordinary(i):
            # Literal hash caches may contain only the proper versions needed by small complements.
            todo=[(i,False)]
            values=[]
            while todo:
                node,close=todo.pop()
                if close:
                    right=values.pop()
                    values[-1]=mpt_join(self.bits[node],values[-1],right)
                    info['regenerated_forks']+=1
                else:
                    ready=direct_hash(self.ids[node]) if direct_hash is not None else None
                    if ready is not None:
                        values.append(ready)
                    elif self.bits[node] is None:
                        info['regenerated_leaf_hashes']+=1
                        values.append(mpt_leaf(*self.leaf(node)))
                    else:
                        todo.extend(((node,True),(self.tree.right[node],False),(node+1,False)))
            return values[0]
        codes={}
        if coded:
            for i in holes:
                flags.extend(self.tree.forks[i:self.tree.end[i]])
            needed=set(holes)
            for h,ids in self.tree.layers.items():
                if not h:
                    continue
                want=[j for j,i in enumerate(ids) if i in needed]
                if not want:
                    continue
                erased=[j for j,i in enumerate(ids) if i not in opened]
                sums=checks[h-1]
                if len(ids)<=65536 and sums is not None:
                    require(len(erased)<=len(sums),'wrong registered check extent for this native cut')
                    parts=project(len(ids),erased,want,sums)
                    codes.update((ids[j],part) for j,part in zip(want,parts,strict=True))
                    info['projected_words']+=len(parts)
        hint=bytearray((len(flags)+7)//8)
        for j,f in enumerate(flags):
            if f:
                hint[j//8]|=1<<(j%8)
        words=b''.join(codes[i] if i in codes else ordinary(i) for i in holes)
        packet=(b'VISP1'+bytes([coded])+varint(len(program))+program+varint(len(flags))+hint+words)
        info.update(hint_bits=len(flags),program_bytes=len(program),sibling_bytes=len(words))
        return bytes(packet),info


class Opened:
    def __init__(self,root,bits,right,term,values):
        self.root,self.bits,self.right,self.term,self.values=root,bits,right,term,values

    def lookup(self,name,*,wire=False):
        require(valid_name(name),'bad native lookup name')
        if not self.bits:
            return (None,b'') if wire else None
        i=0
        route=[]
        last=-1
        while self.bits[i] is not None:
            b=self.bits[i]
            require(last<b<8192,'incorrect native fork order')
            last=b
            a,z=i+1,self.right[i]
            i,side=(z,a) if bit(name,b) else (a,z)
            if wire:
                route.append(varint(b)+self.values[side])
        require(i in self.term,'requested original name entered a hidden component')
        other,v=self.term[i]
        positive=other==name
        if not wire:
            return v if positive else None
        tip=b'' if positive else varint(len(other))+other+b' '+v
        return v if positive else None,tip+b''.join(reversed(route))


def path_only(db,epoch,names,*,cached=None,expand_leaves=False,parent_xor=None,largest=False,grouped=None):
    """Serve an ordinary old multiproof from its routed paths; no full-snapshot shape is constructed."""
    root=db._root_id(epoch)
    require(names and all(map(valid_name,names)),'invalid original name request')
    nav={}
    leaves={}
    def fork(v):
        if v not in nav:
            site=db.meta.rank('branch_sites',v)-1
            b=db.meta.number('bits',site)
            nav[v]=(b,*db._children(v))
        return nav[v]
    def terminal(v):
        if v not in leaves:
            k,ticket=db._leaf(v)
            leaves[v]=k,ticket[-1]
        return leaves[v]
    opened=set()
    reps={}
    for name in names:
        v=root
        new_path=[]
        while v>=0:
            opened.add(v)
            if v>=db.j:
                break
            if grouped is not None and v not in reps:
                new_path.append(v)
            b,left,right=fork(v)
            v=right if bit(name,b) else left
        if new_path:
            rep=terminal(v)[0]
            reps.update((i,rep) for i in new_path)
    info=Counter()
    target_bit=None
    correction=0
    def hidden(v):
        nonlocal correction
        stack=[(v,False)]
        labels=[]
        while stack:
            w,closing=stack.pop()
            if closing:
                r=labels.pop()
                b,a,z=fork(w)
                if b==target_bit:
                    if a<db.j:
                        correction^=int.from_bytes(labels[-1],'little')
                    if z<db.j:
                        correction^=int.from_bytes(r,'little')
                    info['corrected_hidden_forks']+=1
                labels[-1]=mpt_join(b,labels[-1],r)
                info['regenerated_forks']+=1
            elif w>=db.j:
                labels.append(mpt_leaf(*terminal(w)))
                info['regenerated_leaf_hashes']+=1
            else:
                # Cached roots below a shallower branch may conceal an XOR contribution.
                word=None if cached is None or target_bit is not None and fork(w)[0]<=target_bit else cached(w)
                if word is not None:
                    labels.append(word)
                else:
                    _,a,b=fork(w)
                    stack.extend(((w,True),(b,False),(a,False)))
        return labels[0]
    program=bytearray()
    added=bytearray()
    holes=[]
    parents=[]
    todo=[(root,-1)] if root>=0 else []
    while todo:
        v,parent=todo.pop()
        if v not in opened and (not expand_leaves or v>=db.j):
            program.append(0)
            holes.append((fork(parent)[0],v))
            parents.append(parent)
        elif v<db.j:
            b,a,z=fork(v)
            program.extend(varint(b+2))
            todo.extend(((z,v),(a,v)))
        else:
            k,value=terminal(v)
            program.extend(b'\1'+varint(len(k))+k+value)
    masked=-1
    pick=b''
    if grouped is not None and holes:
        require(parent_xor is None and not expand_leaves and not largest,'incompatible connected mask policy')
        added,masks=group_words(grouped,epoch,holes,parents,reps,db.j,hidden)
        width=varint(grouped.width)
        info.update(program_bytes=len(program),sibling_bytes=len(added),hidden_frontiers=len(holes),
                    split_mask_words=masks,selector_bytes=len(width),navigation_forks=len(nav))
        return bytes(b'VISP1\4'+varint(len(program))+program+b'\0'+width+added),info
    if holes and parent_xor is not None:
        require(not expand_leaves,'cannot combine a native leaf expansion with a masked branch')
        b=min(b for b,_ in holes)
        masked=next(i for i,(branch,_) in enumerate(holes) if branch==b)
        if largest and len(holes)>1:
            def scan(v):
                todo=[v]
                while todo:
                    node=todo.pop()
                    if node<db.j:
                        yield node
                        _,a,z=fork(node)
                        todo.extend((z,a))
            active=[(j,scan(v)) for j,(_,v) in enumerate(holes) if v<db.j]
            winner=masked
            while active:
                if len(active)==1:
                    winner=active[0][0]
                    break
                running=[]
                # One unit per real fork. No old hashes or leaf bodies are read by this race.
                winner=active[0][0]
                for j,it in active:
                    if next(it,None) is not None:
                        running.append((j,it))
                        info['extent_steps']+=1
                active=running
            if winner!=masked:
                masked=winner
                pick=varint(masked)
                b=holes[masked][0]
            if b!=min(h[0] for h in holes):
                target_bit=b
        mask=int.from_bytes(parent_xor(epoch,b),'little')
    for i,(parent,v) in enumerate(holes):
        if i==masked and v<db.j:
            added.extend(bytes(32))
            continue
        word=hidden(v)
        if masked>=0 and parent==b and v>=db.j:
            mask^=int.from_bytes(word,'little')
        added.extend(word)
    if masked>=0:
        added[32*masked:32*(masked+1)]=(mask^correction).to_bytes(32,'little')
    info.update(program_bytes=len(program),sibling_bytes=len(added),hidden_frontiers=len(added)//32,
                split_mask_words=int(masked>=0),selector_bytes=len(pick),
                navigation_forks=len(nav))
    mode=3 if pick else 2 if masked>=0 else 0
    return bytes(b'VISP1'+bytes([mode])+varint(len(program))+program+b'\0'+pick+added),info


def _split_verify(tree,bits,terms,symbols,choice):
    """All other hidden subtrees lie strictly below the first partially opened split."""
    parents={}
    for i,b in enumerate(bits):
        if b is not None:
            for child in (i+1,tree.right[i]):
                if child in symbols:
                    parents[child]=i
    require(parents and len(parents)==len(symbols),'empty or uncontained masked side')
    if choice is None:
        hole=min(parents,key=lambda i:(bits[parents[i]],i))
    else:
        require(choice<len(symbols),'invalid explicit native side selector')
        hole=list(symbols)[choice]
    parent=parents[hole]
    split=bits[parent]
    recovered=int.from_bytes(symbols[hole],'little')
    deferred=[]
    values={}
    stats=Counter()
    for i in reversed(range(len(bits))):
        b=bits[i]
        if b is None:
            if i in terms:
                values[i]=mpt_leaf(*terms[i])
                stats['native_leaves']+=1
            elif i!=hole:
                values[i]=symbols[i]
        else:
            a,z=i+1,tree.right[i]
            if b==split:
                for child in (a,z):
                    if child!=hole and (bits[child] is not None or child in symbols):
                        require(child in values,'masked parent split is not an antichain')
                        recovered^=int.from_bytes(values[child],'little')
                        stats['xor_operands']+=1
            if a in values and z in values:
                values[i]=mpt_join(b,values[a],values[z])
                stats['native_forks']+=1
            else:
                deferred.append(i)
    values[hole]=recovered.to_bytes(32,'little')
    for i in deferred:
        values[i]=mpt_join(bits[i],values[i+1],values[tree.right[i]])
        stats['native_forks']+=1
    return values,stats


def verify(root,names,packet,*,widths=None):
    """Reconstitute a conventional visible native proof. A width policy only chooses the wire interpretation."""
    src=Reader(packet)
    require(src.take(5)==b'VISP1','invalid old root side-proof format')
    coded=src.number(1)
    require(coded in (0,1,2,3,4,5,6),'unknown coded side layout')
    instructions=Reader(src.take(natural(src)))
    count=natural(src)
    hint=src.take((count+7)//8)
    require((coded==1 or not count) and (not count%8 or hint[-1]>>(count%8)==0),'noncanonical hidden shape')
    if not len(instructions.data):
        src.done()
        require(root==EMPTY and not coded and not count,'nonempty claimed empty native tree')
        return Opened(root,[],[],{},{}),Counter()
    taken=0
    term={}
    visible=set()
    holes=[]
    bits=[]
    forks=[]
    todo=[(False,-1)]
    while todo:
        private,last=todo.pop()
        i=len(bits)
        b=None
        if not private:
            op=natural(instructions)
            if not op:
                private=True
                holes.append(i)
            else:
                visible.add(i)
                if op==1:
                    n=natural(instructions)
                    require(1<=n<=1024,'invalid native terminal size')
                    k=instructions.take(n)
                    require(valid_name(k),'invalid native terminal')
                    term[i]=k,instructions.take(32)
                else:
                    b=op-2
                    require(last<b<8192,'non-increasing native fork')
        fork=b is not None
        if private and coded==1:
            require(taken<count,'incomplete hidden topology')
            fork=bool((hint[taken//8]>>(taken%8))&1)
            taken+=1
        bits.append(b)
        forks.append(fork)
        if fork:
            todo.extend(((private,b),(private,b)))
    instructions.done()
    require(taken==count,'unused hidden-subtree hints')
    tree=Shape(forks)
    choice=natural(src) if coded==3 else None
    width=natural(src) if coded==4 else None
    symbols={i:src.take(32) for i in holes}
    src.done()
    if coded in (5,6):
        values={i:mpt_leaf(*pair) for i,pair in term.items()}
        stats=Counter(native_leaves=len(values))
        for i in reversed(range(len(bits))):
            if bits[i] is None:
                continue
            a,z=i+1,tree.right[i]
            if a in symbols or z in symbols:
                hidden,seen=(a,z) if a in symbols else (z,a)
                require(seen in values,'missing occupied child of a paired native fork')
                if coded==5 or bits[seen] is not None:
                    values[hidden]=(int.from_bytes(symbols[hidden],'little')^int.from_bytes(values[seen],'little')).to_bytes(32,'little')
                    stats['xor_operands']+=1
                else:
                    values[hidden]=symbols[hidden]
            values[i]=mpt_join(bits[i],values[a],values[z])
            stats['native_forks']+=1
        require(values.get(0)==root,'old native root differs after parent-word decoding')
        result=Opened(root,bits,tree.right,term,values)
        for name in names:
            result.lookup(name)
        return result,stats
    if coded in (2,3,4):
        values,stats=(decode_groups(tree,bits,term,symbols,width) if coded==4 else
                      _split_verify(tree,bits,term,symbols,choice))
        require(values[0]==root,'old native root differs after split-XOR decoding')
        result=Opened(root,bits,tree.right,term,values)
        for name in names:
            result.lookup(name)
        return result,stats
    values={}
    stats=Counter()
    for h in sorted(tree.layers):
        ids=tree.layers[h]
        occupied={}
        missing=[]
        want=[]
        for j,i in enumerate(ids):
            if i in visible:
                if h:
                    v=mpt_join(bits[i],values[i+1],values[tree.right[i]])
                    stats['native_forks']+=1
                else:
                    v=mpt_leaf(*term[i])
                    stats['native_leaves']+=1
                occupied[j]=values[i]=v
            else:
                missing.append(j)
                if i in symbols:
                    want.append(j)
        if want:
            parts=[symbols[ids[j]] for j in want]
            literal=widths is not None and 0<h<=len(widths) and widths[h-1] is None
            if coded and h and len(ids)<=65536 and not literal:
                if widths is not None:
                    require(h<=len(widths) and len(missing)<=widths[h-1],'proof outside selected erasure policy')
                recovered=restore(len(ids),occupied,missing,want,parts)
                values.update((ids[j],v) for j,v in recovered.items())
                stats['decoded_words']+=len(recovered)
            else:
                values.update((ids[j],v) for j,v in zip(want,parts,strict=True))
    require(values.get(0)==root,'old native root differs after side decoding')
    result=Opened(root,bits,tree.right,term,values)
    for name in names:
        result.lookup(name)
    return result,stats
