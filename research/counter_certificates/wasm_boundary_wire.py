"""Losslessly price and decode untrusted WASM seam evidence beside the strongest existing signed raw source control."""

import struct

import zstandard

import external_prefix_caps as caps
from packed_digit_runs import require
from monotone_graph import Reader
from ct_semantic_index import varint
from compact_manifest_projection import natural
import shared_window_genesis as raw


def changes(patch):
    r=Reader(patch);require(r.take(8)==b'WSpatch1','wrong original machine checkpoint')
    size,ptr,g=r.number(4),r.number(4),r.number(4)
    require(size<=64<<20 and size%65536==0 and ptr<size and g<=64,'invalid original checkpoint header')
    r.take(8*g);head=patch[:r.at];blocks={};last=-1
    while r.at<len(patch):
        p=r.number(4);v=r.take(256)
        require(last<p<size//256 and any(v),'noncanonical original memory difference');blocks[p]=v;last=p
    return head,blocks


def slim(patches):
    dictionary={};defs=[];views=[];previous={}
    for patch in patches:
        head,now=changes(patch);tape=bytearray();last=-1
        for p in sorted(now.keys()|previous.keys()):
            current=now.get(p)
            if current==previous.get(p):continue
            tape.extend(varint(p-last-1));last=p
            if current is None:tape.extend(varint(0))
            else:
                if current not in dictionary:
                    dictionary[current]=len(defs)+1;defs.append(current)
                tape.extend(varint(dictionary[current]))
        views.append([head,bytes(tape)]);previous=now
    return [b'WSdelta1',b''.join(defs),views]


def unslim(value,k):
    require(type(value) is list and len(value)==3 and value[0]==b'WSdelta1' and type(value[1]) is bytes
            and len(value[1])%256==0 and type(value[2]) is list and len(value[2])+1==k,'invalid complete checkpoint series')
    pool=[value[1][p:p+256] for p in range(0,len(value[1]),256)];used=set();memo={};out=[]
    require(all(any(v) for v in pool) and len(set(pool))==len(pool),'redundant or zero page fragments')
    for head,tape in value[2]:
        base,empty=changes(head);require(not empty and base==head,'wrong checkpoint metadata')
        size=int.from_bytes(head[8:12],'big');r=Reader(tape);last=-1
        while r.at<len(tape):
            p=last+1+natural(r);tag=natural(r);require(p<size//256 and tag<=len(pool),'outside supplied checkpoint');last=p
            if not tag:
                require(p in memo,'redundant deletion');del memo[p]
            else:
                v=pool[tag-1];require(memo.get(p)!=v,'redundant unmodified memory fragment');memo[p]=v;used.add(tag)
        out.append(head+b''.join(struct.pack('>I',p)+v for p,v in sorted(memo.items())))
    require(len(used)==len(pool),'unreferenced checkpoint byte material')
    return out


def pack(raw_wire,patches):
    if not patches:return raw_wire,dict(kind='exact original serial data',raw_bytes=len(raw_wire),advice=0)
    options=[]
    for tag,data in ((0,patches),(1,slim(patches))):
        plain=caps.encode(data)
        for level in (0,3,19):
            packed=zstandard.ZstdCompressor(level=level).compress(plain) if level else plain
            advice=bytes((tag,bool(level)))+packed
            wire=caps.encode([b'WSexact1',raw_wire,advice]);options.append((len(wire),wire,tag,level,len(advice)))
    _,wire,tag,level,cost=min(options,key=lambda row:row[0]);return wire,dict(kind='previous memory differences' if tag else 'absolute memory differences',
            level=level,advice=cost,raw_bytes=len(raw_wire),all_sizes=[x[0] for x in options])


def unpack(wire,k,n):
    require(type(k) is int and 1<=k<=n,'incorrect source partition extent')
    if k==1:raw_wire,patches=wire,[]
    else:
        tag,raw_wire,advice=caps.decode(wire);require(tag==b'WSexact1' and type(advice) is bytes and len(advice)>2,'invalid raw source and checkpoint package')
        mode,compressed=advice[:2];body=advice[2:];require(mode<=1 and compressed<=1,'unknown native seam codec')
        if compressed:
            require(0<=zstandard.frame_content_size(body)<=1<<30,'invalid expanded source size')
            body=zstandard.ZstdDecompressor().decompress(body,max_output_size=1<<30,allow_extra_data=False)
        data=caps.decode(body);patches=unslim(data,k) if mode else data
        require(type(patches) is list and len(patches)==k-1 and all(type(v) is bytes for v in patches),'wrong source boundary count')
    signature,rows,wasm=raw.unpack(raw_wire,n)
    require(wasm is None,'expected the independently installed exact policy')
    return signature,rows,patches
