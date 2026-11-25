"""Elide native map leaves/row payload fields already determined by the tenant's actual posting proof."""

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from backward_radix_rows import body_hash


def stock_shrink(available,names):
    mode,point=available
    if mode==0:
        return [2,[[None if value is None else True,path] for value,path in point]]
    ids={k:i for i,k in enumerate(names)}
    r=Reader(point)
    require(r.take(6)==b'VISP1\0','expected the ordinary native union')
    op=Reader(r.take(natural(r)));require(natural(r)==0,'unexpected side selectors')
    dst=bytearray()
    while op.at<len(op.data):
        v=natural(op)
        if v==0:dst.append(0)
        elif v==1:
            size=natural(op);k=op.take(size);h=op.take(32)
            if k in ids:
                dst.append(2);dst.extend(varint(ids[k]))
            else:
                dst.append(1);dst.extend(varint(size));dst.extend(k);dst.extend(h)
        else:dst.extend(varint(v+1))
    return [3,varint(len(dst))+dst+r.take(len(r.data)-r.at)]


def stock_expand(mode,point,names,values):
    if mode==2:
        require(len(point)==len(names),'different number of native lookups')
        direct=[]
        for k,(indicator,path) in zip(names,point,strict=True):
            require(indicator is None or indicator is True and values[k] is not None,'invalid paid native leaf')
            direct.append([None if indicator is None else values[k],path])
        return 0,direct
    require(mode==3,'unrecognized derived native point program')
    r=Reader(point);op=Reader(r.take(natural(r)));dst=bytearray()
    while op.at<len(op.data):
        v=natural(op)
        if v==0:dst.append(0)
        elif v==1:
            size=natural(op);require(0<size<=1024,'invalid raw native name')
            dst.extend(b'\1'+varint(size)+op.take(size+32))
        elif v==2:
            i=natural(op);require(i<len(names),'unknown required leaf')
            k=names[i];h=values[k];require(h is not None,'unproved matched native value')
            dst.extend(b'\1'+varint(len(k))+k+h)
        else:dst.extend(varint(v-1))
    return 1,b'VISP1\0'+varint(len(dst))+dst+b'\0'+r.take(len(r.data)-r.at)


def radix_fields(point,names,base,values=None):
    encode=values is None
    ids={k:i for i,k in enumerate(names)}
    def payload(data):
        if not isinstance(data,(list,tuple)):return data
        k,succ,count,post=data
        if encode:
            if k in ids:k=ids[k];post=None
            if succ in ids:succ=ids[succ]
        else:
            if type(k) is int:
                require(0<=k<len(names) and post is None and values[names[k]] is not None,'unknown required radix posting')
                k=names[k];post=values[k]
            if type(succ) is int:
                require(0<=succ<len(names),'wrong registered successor');succ=names[succ]
        return [k,succ,count,post]
    if base==4:
        meta,terminal,route,codes,words=point
        return [meta,[[i,payload(data)] for i,data in terminal],route,codes,words]
    if base==0:
        result=[]
        for slot,data,hops in point:
            resolved=payload(data)
            hs=[list(h) for h in hops];last=hs[-1]
            if encode:
                if last[1]==slot and last[3]==body_hash(*data):last[3]=None
            elif last[3] is None:
                require(last[1]==slot,'wrong implicit final native body');last[3]=body_hash(*resolved)
            result.append([slot,resolved,hs])
        return result
    targets,rows,*rest=point
    return [targets,[[*row[:3],payload(row[3]),*row[4:]] for row in rows],*rest]
