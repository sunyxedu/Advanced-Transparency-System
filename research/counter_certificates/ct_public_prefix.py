"""Fetch or independently verify RFC 6962 leaf_input records from the pinned Google Argon2026h2 log."""

import argparse
from base64 import b64decode
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys
from time import sleep

from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
import requests

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import verify_consistency


# Pinned from the Chrome CT log list, November 18, 2026. Final head is for this read-only log.
URL="https://ct.googleapis.com/logs/us1/argon2026h2/"
KEY="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKjpni/66DIYrSlGK6Rf+e6F2c/28ZUvDJ79N81+gyimAESAyeNZ++TRgjHWg9TVQnKHTSU0T1TtqDupFnSQTIg=="
LOG_ID="1219ENGn9XfCx+lf1wC/+YLJM1pl4dCzAXMXwMjFaXc="
FINAL_SIZE=3501950757
FINAL_ROOT="y/1N4/rB/Ziykeo4ouNW+YI1fByDVKL8XmJXZNTerzU="


def decode(value):
    return b64decode(value,validate=True)


def signed(sth):
    spki=decode(KEY)
    require(sha256(spki).digest()==decode(LOG_ID),"invalid pinned log key")
    n,t=sth["tree_size"],sth["timestamp"]
    root=decode(sth["sha256_root_hash"])
    require(type(n) is int and n==FINAL_SIZE and type(t) is int and 0<=t<1<<64
            and root==decode(FINAL_ROOT),"checkpoint differs from the pinned final tree")
    sig=decode(sth["tree_head_signature"])
    require(len(sig)>=4 and sig[:2]==bytes([4,3]) and int.from_bytes(sig[2:4],"big")==len(sig)-4,
            "invalid SHA-256/ECDSA signed head")
    key=serialization.load_der_public_key(spki)
    message=bytes([0,1])+pack(">QQ",t,n)+root
    key.verify(sig[4:],message,ec.ECDSA(hashes.SHA256()))
    return n,root


def verify(data):
    require(data["LogID"]==LOG_ID and data["Origin"]==URL and type(data["Texts"]) is list,
            "wrong CT log or leaf encoding")
    size,root=signed(data["SignedHead"])
    tree=Directory(TreeHash,False)
    total=0
    for text in data["Texts"]:
        leaf=decode(text)
        require(len(leaf)>=12 and leaf[:2]==bytes(2),"invalid RFC 6962 MerkleTreeLeaf")
        tree.append_leaf(TreeHash.leaf(leaf))
        total+=len(leaf)
    require(0<tree.count<=size,"invalid CT prefix length")
    path=tuple(decode(x) for x in data["ToHead"])
    verify_consistency(tree.count,size,tree.root(),root,path)
    return dict(entries=tree.count,raw_bytes=total,root=tree.root().hex(),signed_size=size,
                signed_root=root.hex(),consistency_hashes=len(path))


def fetch(out,count):
    require(0<count<=FINAL_SIZE,"invalid download size")
    out.parent.mkdir(parents=True,exist_ok=True)
    cache=out.with_suffix(".pages")
    cache.mkdir(exist_ok=True)
    with requests.Session() as session:
        def get(method,**params):
            for attempt in range(5):
                try:
                    response=session.get(URL+"ct/v1/"+method,params=params,timeout=(8,30))
                    if response.status_code in (429,502,503,504) and attempt<4:
                        delay=response.headers.get("Retry-After","")
                        sleep(min(60,int(delay)) if delay.isdigit() else 2**attempt)
                        continue
                    response.raise_for_status()
                    return response.json()
                except (requests.Timeout,requests.ConnectionError):
                    if attempt==4:
                        raise
                    sleep(2**attempt)
        sth=get("get-sth")
        size,_=signed(sth)
        raw=[]
        while len(raw)<count:
            i=len(raw)
            stop=min(count,i+256)
            page=cache/f"{i}-{stop}.json"
            if page.exists():
                chunk=json.loads(page.read_bytes())
            else:
                body=get("get-entries",start=i,end=stop-1)
                chunk=[entry["leaf_input"] for entry in body["entries"]]
                require(0<len(chunk)<=stop-i,"unexpected CT page length")
                for v in chunk:
                    decode(v)
                temp=page.with_suffix(".tmp")
                temp.write_text(json.dumps(chunk,separators=(",",":")))
                temp.replace(page)
            require(type(chunk) is list and 0<len(chunk)<=stop-i,"invalid cached CT page")
            raw.extend(chunk)
        path=get("get-sth-consistency",first=count,second=size)["consistency"] if count<size else []
    data=dict(Origin=URL,LogID=LOG_ID,SignedHead=sth,ToHead=path,Texts=raw)
    report=verify(data)
    temp=out.with_suffix(".tmp")
    temp.write_text(json.dumps(data,separators=(",",":"))+"\n")
    temp.replace(out)
    return report


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    modes=parser.add_subparsers(dest="mode",required=True)
    obtain=modes.add_parser("fetch")
    obtain.add_argument("output",type=Path)
    obtain.add_argument("--count",type=int,required=True)
    modes.add_parser("verify-prefix")
    a=parser.parse_args()
    if a.mode=="fetch":
        print(json.dumps(fetch(a.output,a.count)))
    else:
        print(json.dumps(verify(json.load(sys.stdin))))
