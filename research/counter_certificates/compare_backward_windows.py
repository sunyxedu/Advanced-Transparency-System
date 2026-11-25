"""Shared raw evidence and strong old VIndex posting encodings for distinct-name historical query batches."""

from bisect import bisect_left

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import encode,decode
from laminar_rank_log import frontier,hashes
from monotone_graph import Reader
from native_bounded_proof import ordinary
import ordered_positions as ef
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import U64,VALUE,bit,verify_lookup
from vindex_history import Opening,leaf,verify_positions,verify_raw_records


def delta(ps):
    last=-1;out=bytearray()
    for p in ps:
        require(type(p) is int and p>last,'unordered positions')
        out.extend(varint(p-last-1));last=p
    return bytes(out)


def undelta(buf,limit):
    require(type(buf) is bytes,'missing ordinal tape')
    p=-1;result=[];r=Reader(buf)
    while r.at<len(r.data):
        p+=1+natural(r);require(p<limit,'out-of-range ordinal');result.append(p)
    return result


def runs(ps):
    result=bytearray();i=0;previous=-1
    while i<len(ps):
        j=i+1
        while j<len(ps) and ps[j]==ps[j-1]+1:j+=1
        result.extend(varint(ps[i]-previous-1));result.extend(varint(j-i-1));previous=ps[j-1];i=j
    return bytes(result)


def unruns(buf,limit):
    r=Reader(buf);previous=-1;result=[]
    while r.at<len(r.data):
        start=previous+1+natural(r);previous=start+natural(r)
        require(previous<limit,'invalid ordinal span');result.extend(range(start,previous+1))
    return result


def raw_part(raw,rows,n,answers):
    ps=sorted({p for answer in answers for p in answer})
    pos={p:i for i,p in enumerate(ps)}
    refs=[delta([pos[p] for p in answer]) for answer in answers]
    unique=[];ids={};which=[]
    for p in ps:
        body=rows[p]
        if body not in ids:
            ids[body]=len(unique);unique.append(body)
        which.append(ids[body])
    bodies=[rows[p] for p in ps]
    if len(unique)<len(ps):
        pooled=[unique,b''.join(varint(i) for i in which)]
        if len(encode(pooled))<len(encode(bodies)):bodies=pooled
    return [delta(ps),bodies,frontier(raw.at(n),ps),refs]


def raw_read(root,n,q,part):
    coords,bodies,sides,refs=part;ps=undelta(coords,n)
    if len(bodies)==2 and isinstance(bodies[0],list):
        unique,stream=bodies;source=Reader(stream);result=[]
        for _ in ps:
            i=natural(source);require(i<len(unique),'bad shared body');result.append(unique[i])
        require(source.at==len(stream),'extra raw body choices');bodies=result
    require(len(refs)==len(q) and len(ps)==len(bodies),'different original body or answer cardinality')
    verify_raw_records(n,root,tuple(ps),tuple(bodies),hashes(sides))
    used=set();answers=[]
    for request,path in zip(q,refs,strict=True):
        iset=undelta(path,len(ps));used.update(iset)
        answers.append([(ps[i],bodies[i]) for i in iset])
    require(used==set(range(len(ps))),'extra undisclosed-original selection')
    return answers


def stock_map_proofs(db,epoch,names):
    direct=[]
    for key in names:
        value,path,_=db.lookup(epoch,key);direct.append([value,path])
    root=U64.unpack(db.files['roots'].take((db.epochs-epoch)*8,8))[0]
    if not root:
        return [[0,direct],[1,b'VISP1\0\0\0']]
    program=bytearray();sides=bytearray()
    def walk(i,keys):
        _,_,code,a,b,digest=db.node(i)
        if not keys:
            program.append(0);sides.extend(digest)
        elif code:
            branch=code-1;program.extend(varint(branch+2))
            left=[];right=[]
            for key in keys:(right if bit(key,branch) else left).append(key)
            walk(a,left);walk(b,right)
        else:
            length=int.from_bytes(db.files['keys'].take(a,2),'big')
            k=db.files['keys'].take(a+2,length);value=VALUE.unpack(db.files['values'].take(b,VALUE.size))[-1]
            program.extend(b'\1'+varint(length)+k+value)
    walk(root,names)
    joint=b'VISP1\0'+varint(len(program))+program+b'\0'+sides
    return [[0,direct],[1,bytes(joint)]]


def stock_read(root,names,material):
    mode,packet=material
    if mode==0:
        require(len(names)==len(packet),'missing native names')
        values={}
        for k,(v,p) in zip(names,packet,strict=True):
            verify_lookup(root,k,v,p);values[k]=v
        return values
    require(mode==1,'unknown stock name proof type')
    _,view,_=ordinary(root,names,packet)
    return {k:view.lookup(k) for k in names}


def post_options(owner,epoch,n,request,ps):
    key,lo,hi,latest=request
    if lo==hi:return [None]
    packet=owner.window(epoch,key,lo,hi,latest)
    if packet[1] is None:return [None]
    before,_,after,hidden,ops=packet[1]
    if latest and ps:before=-1
    variants=[[0,before,after,b''.join(hidden),ops]]
    allpos=owner.positions[owner.ids[key]]
    full=allpos[:bisect_left(allpos,n)]
    variants.extend(([1,delta(full)],[2,runs(full)]))
    variants.append([5,len(full),ef.encode(0,n,full)])
    if ps:
        received=set(ps);other=[p for p in full if p not in received]
        variants.extend(([6,delta(other)],[7,runs(other)],[8,len(other),ef.encode(0,n,other)]))
    if len(full)>n//4:
        found=set(full);missing=[i for i in range(n) if i not in found]
        variants.extend(([3,delta(missing)],[4,runs(missing)]))
    return variants


def eval_post(request,n,form,ans):
    """Recover the original uncounted native root, checking its exact window as well."""
    _,lo,hi,latest=request
    ps=tuple(p for p,_ in ans)
    if form is None:
        require(not ps,'unproved occurrence results')
        return None
    require(lo<hi,'extra evidence on empty window')
    if form[0]==0:
        _,before,after,sides,ops=form
        if before==-1:
            require(latest and len(ps)==1,'missing shared final position');before=ps[0]
        middle=() if latest else ps
        opened=((before,) if before is not None else ())+middle+((after,) if after is not None else ())
        words=hashes(sides)
        require(opened and type(ops) is bytes and len(ops)==2*(len(opened)+len(words))-1,'invalid pruned native geometry')
        stack=[];wi=pi=0;kind=0
        lower=hi if latest else lo
        require((before is None or type(before) is int and 0<=before<lower) and
                (after is None or type(after) is int and hi<=after<n) and
                all(type(p) is int and lo<=p<hi for p in middle) and
                all(a<b for a,b in zip(opened,opened[1:])),'invalid original guard or returned order')
        for op in ops:
            if op==3:
                require(len(stack)>=2,'missing native children')
                right=stack.pop();stack[-1]=TreeHash.join(stack[-1],right)
            else:
                require(kind<=op<=2,'noncontiguous exposed original interval');kind=op
                if op==1:
                    require(pi<len(opened),'extra post opening');stack.append(leaf(opened[pi]));pi+=1
                else:
                    require(wi<len(words) and (before is not None if op==0 else after is not None),'unbounded old subtree')
                    stack.append(words[wi]);wi+=1
        require(len(stack)==1 and pi==len(opened) and wi==len(words),'unconsumed posting proof')
        actual=((before,) if before is not None and before>=lo else ()) if latest else middle
        result=stack[0]
    else:
        mode=form[0]
        require(mode in (1,2,3,4,5,6,7,8),'unknown exact full-posting encoding')
        if mode in (5,8):
            events=list(ef.decode(0,n,form[1],form[2]))
        else:
            events=(undelta if mode in (1,3,6) else unruns)(form[1],n)
        if mode in (3,4):
            missing=set(events);events=[p for p in range(n) if p not in missing]
        elif mode in (6,7,8):
            require(set(events).isdisjoint(ps),'repeated paid posting')
            events=sorted((*events,*ps))
        tree=Directory(TreeHash,False)
        for p in events:tree.append_leaf(leaf(p))
        require(events,'empty native posting value')
        result=tree.root()
        actual=tuple(events[bisect_left(events,lo):bisect_left(events,hi)])
        if latest:actual=actual[-1:]
    require(actual==ps,'omitted or substituted original answers')
    return result


def check_post(value,request,n,form,ans):
    require(eval_post(request,n,form,ans)==value,'different old posting root')
