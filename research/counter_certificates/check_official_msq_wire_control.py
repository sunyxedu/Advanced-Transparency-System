"""Reprice authentic MerkleSquare packets using the already returned raw bodies and first master key."""

import argparse
import json
from pathlib import Path

from check_official_merkle_square_roles import OUT,ZIP,read_service
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require


def strip(req,packet,signed):
    msg,signature,native,bodies,rawproof=decode(packet)
    kind,start,proof,hits,master,firstproof=native
    _,_,_,lo,hi,_=req
    vk=master[1][40:] if master is not None else b''
    body=iter(bodies)
    words=[]
    for p,value,sig in hits:
        pos=int.from_bytes(value[:8],'big')
        require((not signed and len(value)==40) or (signed and len(vk)==32 and value[40:]==vk),
                'different native local-master profile')
        row=[p,pos]
        if lo<=pos<hi:
            data=next(body,None)
            require(type(data) is bytes and TreeHash.leaf(data)==value[8:40],'different actual returned row')
        else:
            row.append(value[8:40])
        if signed:
            row.append(sig)
        words.append(row)
    require(next(body,None) is None,'unrequested original bodies')
    if master is not None:
        exact=next((i for i,z in enumerate(hits) if z==master),None)
        if exact is None:
            pos=int.from_bytes(master[1][:8],'big')
            first=[master[0],pos,master[1][8:40],master[2]]
        else:
            first=exact
        source=[vk,first,firstproof]
    else:
        source=None
    return encode([b'MSqOut01',msg,signature,[kind,start,proof,words,source],bodies,rawproof])


def restore(req,packet,signed):
    tag,msg,signature,native,bodies,rawproof=decode(packet)
    require(tag==b'MSqOut01','wrong original wire profile')
    kind,start,proof,words,source=native
    _,_,_,lo,hi,_=req
    require((source is not None)==bool(signed and words),'missing or extraneous master')
    vk=source[0] if source else b''
    require(not vk or len(vk)==32,'wrong master-key size')
    hits=[];items=iter(bodies)
    for row in words:
        i,pos=row[:2]
        included=lo<=pos<hi
        require(type(pos) is int and 0<=pos<1<<64 and len(row)==2+int(not included)+int(signed),'bad native claim fields')
        if included:
            value=next(items,None)
            require(type(value) is bytes,'missing returned original body')
            h=TreeHash.leaf(value)
        else:
            h=row[2]
        require(type(h) is bytes and len(h)==32,'truncated original digest')
        hits.append([i,pos.to_bytes(8,'big')+h+vk,row[-1] if signed else b''])
    require(next(items,None) is None,'extra original row')
    if source:
        first=source[1]
        if type(first) is int:
            require(0<=first<len(hits),'wrong claimed master row')
            master=hits[first]
        else:
            i,pos,h,sig=first
            require(type(pos) is int and 0<=pos<1<<64 and len(h)==32,'invalid original first row')
            master=[i,pos.to_bytes(8,'big')+h+vk,sig]
        firstproof=source[2]
    else:
        master,firstproof=None,b''
    return encode([msg,signature,[kind,start,proof,hits,master,firstproof],bodies,rawproof])


def run(folder,binary):
    trust,requests,packets=decode((folder/'detached.cbor').read_bytes())
    smaller=[strip(q,p,trust[2]) for q,p in zip(requests,packets,strict=True)]
    restored=[restore(q,p,trust[2]) for q,p in zip(requests,smaller,strict=True)]
    require(restored==packets,'restored packet differs from the original proof and actual signed raw values')
    checked=read_service(trust,requests,restored,binary)
    stats=dict(queries=len(checked),returned=sum(map(len,checked)),
        original=sum(map(len,packets)),original_zstd=sum(len(ZIP.compress(p)) for p in packets),
        output_derived=sum(map(len,smaller)),output_derived_zstd=sum(len(ZIP.compress(p)) for p in smaller),
        best_complete_zstd=sum(min(len(ZIP.compress(a)),len(ZIP.compress(b))) for a,b in zip(packets,smaller,strict=True)))
    (folder/'output-conditional.json').write_text(json.dumps(stats,indent=2)+'\n')
    return stats


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--binaries',type=Path,default=OUT/'bin')
    a=p.parse_args();print(json.dumps(run(OUT/a.case,(a.binaries/'clean').resolve())))
