"""Read a signed original prefix or a signed, sparse interval without renumbering its entries."""

from base64 import b64decode
from dataclasses import dataclass
from hashlib import sha256
import json
import subprocess
import sys

from ct_cold_disclosure import TreeHash
import ct_public_interval
from ct_public_prefix import LOGS
from rank_page_cover import Directory
import rfc_interval_store
from packed_digit_runs import require


def starts(size,identity,width=512):
    result=[]
    for q in range(4):
        lo=(8*q+2)*size//32
        hi=(8*q+6)*size//32
        a=(lo+width-1)//width
        b=(hi-width)//width
        assert a<=b
        h=sha256(b"source-class-window-v1"+identity+bytes([q])).digest()
        result.append((a+int.from_bytes(h,"big")%(b-a+1))*width)
    return result


@dataclass
class Sample:
    base: int
    rows: tuple
    tree: object
    signed_size: int | None = None

    @property
    def end(self):
        return self.base+len(self.rows)

    def slice(self,a,b):
        assert self.base<=a<=b<=self.end
        return self.rows[a-self.base:b-self.base]


def load(data,verifier,ct_log=None):
    obj=json.loads(data)

    def verified_sample(base, rows, tree):
        # Each branch has already verified the signature and the link to this exact prefix or interval.
        if ct_log is not None:
            signed_size = obj["SignedHead"]["tree_size"]
        else:
            text = b64decode(obj["SignedHead"], validate=True).splitlines()
            require(len(text) >= 3 and text[0] == b"go.sum database tree" and text[1].isdigit(),
                    "invalid verified sumdb checkpoint text")
            signed_size = int(text[1])
        require(type(signed_size) is int and base+len(rows) <= signed_size < 1 << 64,
                "verified corpus extends beyond its signed checkpoint")
        return Sample(base, tuple(rows), tree, signed_size)

    if "Base" in obj and ct_log is not None:
        old,new,peaks,rows=ct_public_interval.verify(obj,LOGS[ct_log])
        a=obj["Base"]
        tree=rfc_interval_store.Archive(a,peaks,rows)
        assert tree.at(a).root==old and tree.at(tree.count).root==new
        return verified_sample(a,rows,tree)
    if "Base" in obj:
        checked=subprocess.run([verifier,"verify-interval"],input=data,capture_output=True,check=True)
        witness=json.loads(checked.stdout)
        a=obj["Base"]
        rows=tuple(b64decode(r,validate=True) for r in obj["Texts"])
        peaks=tuple(bytes.fromhex(v) for v in witness["Peaks"])
        tree=rfc_interval_store.Archive(a,peaks,rows)
        assert tree.at(a).root.hex()==witness["Old"] and tree.at(tree.count).root.hex()==witness["New"]
        return verified_sample(a,rows,tree)
    cmd=[sys.executable,verifier,"verify-prefix","--log",ct_log] if ct_log else [verifier,"verify-prefix"]
    subprocess.run(cmd,input=data,capture_output=True,check=True)
    tree=Directory(TreeHash,True)
    rows=tuple(b64decode(r,validate=True) for r in obj["Texts"])
    for r in rows:
        tree.append_leaf(TreeHash.leaf(r))
    return verified_sample(0,rows,tree)
