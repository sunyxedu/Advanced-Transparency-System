"""Encode a native proof's selected ordinal runs when its public ordered tree shape is reproducible."""

from bisect import bisect_left
from compact_manifest_projection import natural
import compact_snapshot_hash as compact
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_range_index import exact_height,optimal_split,parameters,split_count
from rank_page_cover import split_size


def encode(head,requests,original):
    packet=compact.compact(head,requests,original)
    meta=Reader(packet[1])
    tags=list(compact.tags_read(meta,natural(meta)))
    counts=iter([natural(meta)+1 for d in tags if d==0])
    rank=0
    runs=[]
    for tag in tags:
        if tag==0:
            rank+=next(counts)
        elif tag==1:
            if runs and runs[-1][1]==rank:
                runs[-1]=(runs[-1][0],rank+1)
            else:
                runs.append((rank,rank+1))
            rank+=1
    data=bytearray(varint(len(runs)))
    end=0
    for first,stop in runs:
        data.extend(varint(first-end)+varint(stop-first-1))
        end=stop
    data.extend(meta.data[meta.at:])
    return [b'PXranks2' if packet[0]==b'BHpack02' else b'PXranks1',bytes(data),packet[2],packet[3]]


def read(head,requests,packet,*,mode='pascal',groups=1):
    require(type(packet) is list and len(packet)==4 and packet[0] in (b'PXranks1',b'PXranks2')
            and type(packet[3]) is list,'invalid ordered range packet')
    require(mode in ('pascal','exact','rfc') and type(groups) is int and groups>=1,'unknown certified shape')
    meta=Reader(packet[1])
    m=natural(meta)
    require(m<=(head.count+1)//2 and m<=(len(meta.data)-meta.at)//2,'invalid number of native runs')
    stops,starts=[],[]
    end=selected=0
    for i in range(m):
        gap=natural(meta)
        require(i==0 or gap>0,'nonmaximal native ranks')
        start=end+gap
        end=start+natural(meta)+1
        require(end<=head.count,'old rank outside certified snapshot')
        starts.append(start);stops.append(end)
        selected+=end-start
    require(selected<=len({q[0] for q in requests})*len(packet[3])+2*len(requests),
            'unrequested occurrence disclosure')
    tags,counts=[],[]
    def needed(lo,hi):
        i=bisect_left(stops,lo+1)
        return i<m and starts[i]<hi
    def visit(i,n,limits):
        if not needed(i,i+n):
            tags.append(0);counts.append(n)
        elif n==1:
            tags.append(1)
        else:
            if mode=='rfc':
                split=split_size(n);a=b=None
            elif mode=='exact':
                split,a,b=optimal_split(*limits,n)
            else:
                l,r=limits
                split=split_count(l,r,n)
                a,b=(l-1,r),(l,r-1)
            tags.append(2)
            visit(i,split,a);visit(i+split,n-split,b)
    group_count=min(groups,head.count)
    def top(i,ng):
        lo=head.count*i//group_count
        end=head.count*(i+ng)//group_count
        if not needed(lo,end):
            tags.append(0);counts.append(end-lo)
        elif ng==1:
            n=end-lo
            limits=(exact_height(n),)*3 if mode=='exact' else parameters(n)
            visit(lo,n,limits)
        else:
            cut=split_size(ng)
            tags.append(2)
            top(i,cut);top(i+cut,ng-cut)
    if m:
        top(0,group_count)
    body=varint(len(tags))+compact.tags_wire(tags)+b''.join(varint(n-1) for n in counts)+meta.data[meta.at:]
    tag=b'BHpack01' if packet[0]==b'PXranks1' else b'BHpack02'
    return compact.read_compact(head,requests,[tag,body,packet[2],packet[3]])
