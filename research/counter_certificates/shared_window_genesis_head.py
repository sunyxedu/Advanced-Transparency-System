"""Authenticate a directly replayed original prefix to the real external log and any original CT bootstrap pin."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
import json
import subprocess

from ct_cold_disclosure import TreeHash
from ct_public_prefix import LOGS, signed
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path
from shared_window_inputs import common_cells
from vindex_history import digest, uint


@dataclass(frozen=True)
class Addresses:
    n: int

    @staticmethod
    def subroot(start, size):
        return start, size


def pack_head(origin, value):
    if origin in LOGS:
        return [value['tree_size'],value['timestamp'],b64decode(value['sha256_root_hash'],validate=True),
                b64decode(value['tree_head_signature'],validate=True)]
    return value


def public_roots(origin, value, go):
    fixed={}
    if origin in LOGS:
        require(type(value) is list and len(value)==4 and uint(value[0]) and uint(value[1])
                and digest(value[2]) and type(value[3]) is bytes,'invalid compact original CT head')
        log=LOGS[origin]
        form=dict(tree_size=value[0], timestamp=value[1], sha256_root_hash=b64encode(value[2]).decode(),
                  tree_head_signature=b64encode(value[3]).decode())
        n,h=signed(form,log)
        fixed[log.size]=b64decode(log.root,validate=True)
    else:
        require(origin=='sum.golang.org' and go and type(value) is bytes,'unsupported external signed head')
        result=subprocess.run([go,'verify-head'],input=value,capture_output=True)
        require(result.returncode==0,'invalid original Go checkpoint')
        checked=json.loads(result.stdout)
        n,h=checked['N'],b64decode(checked['Hash'],validate=True)
        require(uint(n) and digest(h),'invalid original Go root')
    require(fixed.setdefault(n,h)==h,'inconsistent genuine checkpoint')
    return n,fixed


def roots_and_cover(raw, stops, fill, certified):
    """Reuse every available original prefix node and share siblings for raw, bootstrap and final heads."""
    k=raw.n
    nodes={}
    for a,w in common_cells(stops):
        if a+w<=k:
            nodes[a,w]=raw.subroot(a,w)
        elif a==0 and w in certified:
            nodes[a,w]=certified[w]
        else:
            nodes[a,w]=fill(a,w)
    forks=0
    def at(a,w):
        nonlocal forks
        if not w:
            return TreeHash.empty
        if (a,w) not in nodes:
            require(w>1,'incomplete native signed consistency frontier')
            t=split_size(w)
            nodes[a,w]=TreeHash.join(at(a,t),at(a+t,w-t))
            forks+=1
        return nodes[a,w]
    result={j:at(0,j) for j in stops}
    return result,forks


def prove(origin, link, corpus_tree, size, go, *, digest_only=False):
    head,sampled,sample_root,_,to_signed,to_pin,from_pin=link
    encoded=pack_head(origin,head)
    n,pins=public_roots(origin,encoded,go)
    require(0<=size<=sampled<=corpus_tree.count and corpus_tree.at(sampled).root==sample_root,
            'different raw sample')
    known={}
    def add(a,b,pieces):
        shape=consistency_path(Addresses(b),a)
        require(len(shape)==len(pieces),'incorrect original signed proof length')
        for address,h in zip(shape,pieces,strict=True):
            require(digest(h) and known.setdefault(address,h)==h,'different shared original node')
    add(sampled,n,to_signed)
    if origin in LOGS and LOGS[origin].size<n:
        anchor=LOGS[origin].size
        add(sampled,anchor,to_pin)
        add(anchor,n,from_pin)
    def source(a,w):
        if (a,w) not in known:
            if a+w<=sampled:
                known[a,w]=corpus_tree.at(a+w).subroot(a,w)
            else:
                require(w>1,'unavailable historical signed material')
                d=split_size(w)
                known[a,w]=TreeHash.join(source(a,d),source(a+d,w-d))
        return known[a,w]
    proof=[]
    def send(a,w):
        value=source(a,w)
        proof.append(value)
        return value
    stops=sorted({size,*pins})
    end=corpus_tree.at(size)
    if digest_only:
        require(pins.setdefault(size,end.root)==end.root,"different signed root at the supplied source end")
    got,_=roots_and_cover(corpus_tree.at(0) if digest_only else end,stops,send,pins)
    require(all(got[p]==v for p,v in pins.items()) and got[size]==corpus_tree.at(size).root,
            'source material does not reach public checkpoints')
    return [encoded,b''.join(proof)]


def read(origin, raw, evidence, go):
    require(type(evidence) is list and len(evidence)==2 and type(evidence[1]) is bytes and len(evidence[1])%32==0,
            'wrong original signed prefix format')
    head,wire=evidence
    return read_verified_prefix(raw,wire,public_roots(origin,head,go))


def read_verified_prefix(raw,wire,verified_head):
    # The caller has already authenticated the origin signature before building the raw frontier.
    n,pins=verified_head
    require(type(wire) is bytes and len(wire)%32==0,'wrong original signed suffix')
    require(raw.n<=n,'raw input exceeds signed log head')
    proof=iter(wire[j:j+32] for j in range(0,len(wire),32))
    def get(_a,_w):
        item=next(proof,None)
        require(item is not None,'incomplete original signed suffix')
        return item
    got,walk=roots_and_cover(raw,sorted({raw.n,*pins}),get,pins)
    require(got[raw.n]==raw.root and all(got[p]==v for p,v in pins.items()) and next(proof,None) is None,
            'different native signed root or noncanonical suffix')
    return n,len(wire)//32,walk


def read_digest(origin,size,root,evidence,go):
    """Authenticate a held prefix digest when none of its original records has been preloaded."""
    require(uint(size) and digest(root) and type(evidence) is list and len(evidence)==2
            and type(evidence[1]) is bytes and len(evidence[1])%32==0,"invalid signed digest connection")
    n,pins=public_roots(origin,evidence[0],go)
    signed_root=pins[n]
    require(size<=n and pins.setdefault(size,root)==root,"contradictory signed raw heads")
    r=iter(evidence[1][j:j+32] for j in range(0,len(evidence[1]),32))
    def take(a,w):
        h=next(r,None)
        require(h is not None,"missing raw consistency evidence")
        return h
    empty=Addresses(0)
    got,_=roots_and_cover(empty,sorted(pins),take,pins)
    require(all(got[p]==h for p,h in pins.items()) and next(r,None) is None,"incorrect signed original digest")
    return n,signed_root
