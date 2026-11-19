"""Fetch or verify RFC 6962 leaf_input records against an explicitly selected Chrome-pinned final head."""

import argparse
from base64 import b64decode
from dataclasses import dataclass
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

@dataclass(frozen=True,slots=True)
class Log:
    url: str
    key: str
    log_id: str
    size: int
    root: str
    allow_signed_extension: bool = False


ARGON=Log(URL,KEY,LOG_ID,FINAL_SIZE,FINAL_ROOT)
# Chrome log list v3, independently checked November 19, 2026.
SABRE=Log("https://sabre2026h2.ct.sectigo.com/",
          "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzjXK7DkHgtp3J4bk8n7F3Djym6mrjKfA7YMePmobwPCVVroyM0x1fAkH6eE+ZTVj8Em+ctGqna99CMS0jVk9cw==",
          "H1bRq5RwSkHdP+r99GmTVTAsFDG/5hNGCJ//rnldzC8=",68732791,
          "HWG3vP/FX6JRs5yyXDfrNoUA7D6TZAib9ZE2Llno0II=",True)
LOGS={"argon":ARGON,"sabre":SABRE}


def decode(value):
    return b64decode(value,validate=True)


def signed(sth,log=ARGON):
    spki=decode(log.key)
    require(sha256(spki).digest()==decode(log.log_id),"invalid pinned log key")
    n,t=sth["tree_size"],sth["timestamp"]
    root=decode(sth["sha256_root_hash"])
    require(type(n) is int and type(t) is int and 0<=t<1<<64 and len(root)==32
            and ((n==log.size and root==decode(log.root)) or log.allow_signed_extension and log.size<n<1<<64),
            "checkpoint differs from the configured log pin")
    sig=decode(sth["tree_head_signature"])
    require(len(sig)>=4 and sig[:2]==bytes([4,3]) and int.from_bytes(sig[2:4],"big")==len(sig)-4,
            "invalid SHA-256/ECDSA signed head")
    key=serialization.load_der_public_key(spki)
    message=bytes([0,1])+pack(">QQ",t,n)+root
    key.verify(sig[4:],message,ec.ECDSA(hashes.SHA256()))
    return n,root


def verify(data,log=ARGON):
    require(data["LogID"]==log.log_id and data["Origin"]==log.url and type(data["Texts"]) is list,
            "wrong CT log or leaf encoding")
    size,root=signed(data["SignedHead"],log)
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
    if size != log.size:
        require(tree.count<=log.size,"requested prefix exceeds independent log pin")
        verify_consistency(tree.count,log.size,tree.root(),decode(log.root),tuple(map(decode,data["ToPinned"])))
        verify_consistency(log.size,size,decode(log.root),root,tuple(map(decode,data["AfterPinned"])))
    return dict(entries=tree.count,raw_bytes=total,root=tree.root().hex(),signed_size=size,
                signed_root=root.hex(),consistency_hashes=len(path))


def fetch(out,count,log=ARGON):
    require(0<count<=log.size,"invalid download size")
    out.parent.mkdir(parents=True,exist_ok=True)
    cache=out.with_suffix(".pages")
    cache.mkdir(exist_ok=True)
    with requests.Session() as session:
        def get(method,**params):
            for attempt in range(5):
                try:
                    response=session.get(log.url+"ct/v1/"+method,params=params,timeout=(8,30))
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
        size,_=signed(sth,log)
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
        extra={}
        if size != log.size:
            extra["ToPinned"]=get("get-sth-consistency",first=count,second=log.size)["consistency"] if count<log.size else []
            extra["AfterPinned"]=get("get-sth-consistency",first=log.size,second=size)["consistency"]
    data=dict(Origin=log.url,LogID=log.log_id,SignedHead=sth,ToHead=path,Texts=raw,**extra)
    report=verify(data,log)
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
    inspect=modes.add_parser("verify-prefix")
    for command in (obtain,inspect):
        command.add_argument("--log",choices=tuple(LOGS),default="argon")
    a=parser.parse_args()
    if a.mode=="fetch":
        print(json.dumps(fetch(a.output,a.count,LOGS[a.log])))
    else:
        print(json.dumps(verify(json.load(sys.stdin),LOGS[a.log])))
