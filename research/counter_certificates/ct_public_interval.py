"""Authenticate a raw CT interval and its starting compact frontier using an actual signed parent tree."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from time import sleep

import requests
from ct_cold_disclosure import TreeHash
import ct_public_prefix as ct
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import verify_consistency,verify_inclusion
import rfc_source_batch as batches


def frontier(size, position, leaf, path):
    require(0 <= position < size < 1 << 64, "invalid public leaf position")
    start, span, directions = 0,size,[]
    while span>1:
        half=split_size(span)
        right=position>=start+half
        directions.append((right,half))
        if right:
            start,span=start+half,span-half
        else:
            span=half
    require(len(path)==len(directions),"wrong public path size")
    parts=[]
    for (right,width),node in zip(directions,reversed(path),strict=True):
        if right:
            parts.append((width,node))
    parts.append((1,leaf))
    peaks=[]
    for width,node in parts:
        while peaks and peaks[-1][0]==width:
            node=TreeHash.join(peaks.pop()[1],node)
            width*=2
        require(not peaks or peaks[-1][0]>width,"misaligned extracted prefix mountain")
        peaks.append((width,node))
    require(sum(w for w,_ in peaks)==position+1,"incomplete extracted prefix")
    return tuple(h for _,h in peaks)


def verify(data,log=ct.ARGON):
    require(data["Origin"]==log.url and data["LogID"]==log.log_id,"wrong pinned CT log")
    size,signed=ct.signed(data["SignedHead"],log)
    if size!=log.size:
        verify_consistency(log.size,size,ct.decode(log.root),signed,tuple(map(ct.decode,data["AfterPinned"])))
    first=data["Base"]
    before=ct.decode(data["PreviousLeaf"])
    path=tuple(map(ct.decode,data["PreviousInclusion"]))
    require(type(first) is int and 0<first<size and before[:2]==bytes(2),"invalid preceding CT leaf")
    h=TreeHash.leaf(before)
    verify_inclusion(size,first-1,h,signed,path)
    peaks=frontier(size,first-1,h,path)
    old=batches.fold(peaks)
    raw=tuple(map(ct.decode,data["Texts"]))
    require(0<len(raw)<=log.size-first and all(len(v)>=12 and v[:2]==bytes(2) for v in raw),"invalid CT range")
    shape=batches.phase(first,len(raw))
    pieces=batches.build_roots([TreeHash.leaf(r) for r in raw],shape)
    new=batches.append(first,old,peaks,len(raw),shape,pieces)
    verify_consistency(first,size,old,signed,tuple(map(ct.decode,data["OldToHead"])))
    verify_consistency(first+len(raw),size,new,signed,tuple(map(ct.decode,data["NewToHead"])))
    return old,new,peaks,raw


def fetch(target,first,count,log=ct.ARGON):
    require(0<first<first+count<=log.size,"range outside pinned CT tree")
    with requests.Session() as session:
        def get(method,**params):
            for attempt in range(5):
                try:
                    r=session.get(log.url+"ct/v1/"+method,params=params,timeout=(8,30))
                    if r.status_code in (429,502,503,504) and attempt<4:
                        sleep(min(60,int(r.headers["Retry-After"])) if r.headers.get("Retry-After","").isdigit() else 2**attempt)
                        continue
                    r.raise_for_status()
                    return r.json()
                except (requests.Timeout,requests.ConnectionError):
                    if attempt==4:
                        raise
                    sleep(2**attempt)
        sth=get("get-sth")
        size,_=ct.signed(sth,log)
        point=get("get-entry-and-proof",leaf_index=first-1,tree_size=size)
        entries=[]
        while len(entries)<count:
            at=first+len(entries)
            rows=get("get-entries",start=at,end=min(first+count,at+256)-1)["entries"]
            require(0<len(rows)<=first+count-at,"bad CT page size")
            entries.extend(v["leaf_input"] for v in rows)
        old=get("get-sth-consistency",first=first,second=size)["consistency"]
        new=get("get-sth-consistency",first=first+count,second=size)["consistency"] if first+count<size else []
        after=get("get-sth-consistency",first=log.size,second=size)["consistency"] if size!=log.size else []
    doc=dict(Origin=log.url,LogID=log.log_id,Base=first,SignedHead=sth,
             PreviousLeaf=point["leaf_input"],PreviousInclusion=point["audit_path"],Texts=entries,OldToHead=old,NewToHead=new)
    if size!=log.size:
        doc["AfterPinned"]=after
    verify(doc,log)
    target.parent.mkdir(parents=True,exist_ok=True)
    temp=target.with_suffix(".partial")
    temp.write_text(json.dumps(doc,separators=(",",":"))+"\n")
    temp.replace(target)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("file",type=Path)
    p.add_argument("--fetch",action="store_true")
    p.add_argument("--base",type=int,default=2**31+19)
    p.add_argument("--count",type=int,default=2)
    p.add_argument("--log",choices=tuple(ct.LOGS),default="argon")
    a=p.parse_args()
    log=ct.LOGS[a.log]
    if a.fetch:
        fetch(a.file,a.base,a.count,log)
    data=json.loads(a.file.read_bytes())
    x,y,peaks,rows=verify(data,log)
    print(json.dumps(dict(base=data["Base"],rows=len(rows),old=x.hex(),new=y.hex(),old_peaks=len(peaks),
                          signed_size=data["SignedHead"]["tree_size"],corpus=sha256(a.file.read_bytes()).hexdigest())))
