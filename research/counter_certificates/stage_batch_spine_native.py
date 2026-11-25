"""Stage exact named proofs and three physical provider choices for an unmodified SHA-256 kernel."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from backward_radix_nav_wire import bytes_for,packed_values
from batch_spine_hashes import BRANCH,COL,LEAF,NIL,TAB,column_split,join,layout_for
from batch_spine_service import Archive
from bench_backward_radix_updates import records
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from stage_backward_radix_native import AREA as BASE


OUT=Path('tmp/batch-spine-native-2026-11-25')


def numbers(x,w):return x.to_bytes(w,'big')


def stage(case):
    base=BASE/case;folder=OUT/case;folder.mkdir(parents=True,exist_ok=True)
    dates,frames,_,source=records(case)
    archive=Archive()
    for end,frame in zip(dates,frames,strict=True):
        archive.publish(end,{k:[i for i,_ in values] for k,values in frame})
    hist=archive.history
    scopes=decode((Path('tmp/batch-spine-service-2026-11-25')/case/'heads').read_bytes())
    require([h.wire() for h in hist.heads[1:]]==[s[2] for s in scopes],"different independently verified batch heads")
    D=hist.heads[-1].slots;N=len(hist.events);E=len(hist.heads)
    keys=sorted(hist.owners.items());T=len(keys)
    must={h:i for i,(_,h) in enumerate(keys,1)};must[NIL]=0
    event_id={(e,s):i for i,(e,s,_) in enumerate(hist.events,1)}
    ew,sw,tw=map(bytes_for,(E,D,T));aw=bytes_for(max(N,T))
    global_layout,bounds=layout_for(D,1)
    idx={z:j for j,z in enumerate(bounds)}
    agg=[];meta=bytearray();offsets=[0];gate_offsets=[0];cell_ids=[];gate_ids=[]
    pool={};live={};begin=0;masks=[]
    def gate(h):
        rank=pool.get(h)
        if rank is None:rank=len(pool);pool[h]=rank
        gate_ids.append(rank)
    for epoch,h in enumerate(hist.heads):
        shape,_=layout_for(h.slots,1)
        prev=hist.heads[epoch-1] if epoch else None
        old_levels=layout_for(prev.slots,1)[0] if prev else ()
        for z,b in shape[len(old_levels):]:
            if prev and prev.slots:live[z,0]={0:must[prev.token]}
        stop=begin
        while stop<T and keys[stop][0][0]==epoch:stop+=1
        for (e,top,p),digest in keys[begin:stop]:
            t=hist.tokens[digest];coordinate=t.coordinate
            ci=must[t.child] if t.kind not in (LEAF,BRANCH) else 0
            if t.kind==LEAF:
                field=event_id[e,coordinate]
                require(t.value==archive.state_at(e,coordinate).digest(),"different genuine payload")
            else:
                field=len(agg)+1;agg.append(t.value)
                levels=shape[idx[t.bottom]:idx[top]]
                cols=[]
                for z,b in levels:
                    parent=p if t.kind==BRANCH else coordinate>>(z+b)
                    table=live.setdefault((z,parent),{})
                    arr=[table.get(c,0) for c in range(1<<b)]
                    if t.kind==BRANCH:
                        for c in range(1<<b):
                            child=(e,z,(parent<<b)|c)
                            if child in hist.owners:arr[c]=table[c]=must[hist.owners[child]]
                    else:
                        own=(coordinate>>z)&((1<<b)-1)
                        arr[own]=0;table[own]=ci if z==t.bottom else must[digest]
                    cell_ids.extend(arr)
                    n=len(arr)
                    heap=[NIL]*n+[keys[h-1][1] if h else NIL for h in arr]
                    for i in reversed(range(1,n)):heap[i]=join(TAB,heap[2*i],heap[2*i+1])
                    for v in heap[1:n]:gate(v)
                    cols.append(heap[1])
                if t.kind==BRANCH:
                    require(cols[0]==t.value,"different true active child table")
                else:
                    tree=[]
                    def build(a,n,tail):
                        i=len(tree);tree.append(None)
                        if n==1:tree[i]=cols[a]
                        else:
                            k,rt=column_split(a,n,tail)
                            tree[i]=join(COL,build(a,k,False),build(a+k,n-k,rt))
                        return tree[i]
                    require(build(0,len(cols),True)==t.value,"different masked historical column root")
                    for v in tree:gate(v)
            offsets.append(len(cell_ids));gate_offsets.append(len(gate_ids))
            meta.extend(bytes((t.kind,top,t.bottom))+numbers(e,ew)+numbers(coordinate,sw)+numbers(ci,tw)+numbers(field,aw))
        begin=stop
    (folder/'tokens').write_bytes(pack('>8s4Q4B',b'SpToken1',T,N,E,D,ew,sw,tw,aw)+meta)
    (folder/'aggregates').write_bytes(b''.join(agg))
    (folder/'roots').write_bytes(b''.join(h for _,h in keys))
    heads=bytearray(b'SpScope1')
    for i,h in enumerate(hist.heads):heads.extend(pack('>QQQ',hist.ends[i],h.slots,must[h.token])+h.token)
    (folder/'heads').write_bytes(heads)
    mask_width=bytes_for(1<<(len(bounds)-1))
    with (folder/'events').open('wb') as f:
        f.write(bytes((mask_width,)))
        for _,s,mask in hist.events:
            bits=0
            while mask:
                low=mask&-mask
                bits|=1<<idx[low.bit_length()-1];mask^=low
            f.write(numbers(s,sw)+numbers(bits,mask_width))
    def table_file(name,positions,items,max_id):
        ptr=bytes_for(positions[-1]);bits=max(1,max_id.bit_length())
        with (folder/name).open('wb') as f:
            f.write(pack('>8sBBQ',b'SpArray1',ptr,bits,len(positions)))
            for v in positions:f.write(numbers(v,ptr))
            f.write(packed_values(items,bits))
    table_file('cells',offsets,cell_ids,T)
    table_file('gates',gate_offsets,gate_ids,len(pool)-1)
    (folder/'gate-pool').write_bytes(b''.join(pool))
    asks=(base/'named-requests').read_bytes()
    require(asks[:8]==b'RdCPUq02',"input must contain actual names with no index hint")
    stock=(base/'vindex-answers').read_bytes();vpos=0
    p=12;asks_n=int.from_bytes(asks[8:12],'big');matched=0
    with (folder/'answers').open('wb') as out:
        for _ in range(asks_n):
            e=int.from_bytes(asks[p:p+4],'big');size=int.from_bytes(asks[p+12:p+14],'big')
            k=asks[p+14:p+14+size];p+=14+size
            point,body=archive.key(e,k);matched+=body is not None
            present=stock[vpos+32]
            require(present==int(body is not None),"different result of upstream VIndex lookup")
            vpos+=33
            if present:
                require(stock[vpos:vpos+32]==body.post and int.from_bytes(stock[vpos+48:vpos+56],"big")==body.count,
                        "different upstream original posting value or count")
                vpos+=56
            nproof=int.from_bytes(stock[vpos:vpos+4],"big");vpos+=4+nproof
            data=encode(point);out.write(pack('>I',len(data))+data)
    require(p==len(asks) and vpos==len(stock),"surplus upstream source material")
    save_report(folder/'stage.json',dict(case=case,source=source,slots=D,changes=N,tokens=T,epochs=E-1,
                requests=asks_n,hits=matched,expected=sha256((folder/'answers').read_bytes()).hexdigest(),
                gates=len(gate_ids),unique_gates=len(pool)))
    print(case,asks_n,len(pool),"true named point statements",flush=True)


if __name__=='__main__':
    import sys
    stage(sys.argv[1])
