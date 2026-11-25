"""Exhaust original coordinate sharing, masked raw work and detached transferable historical RFC responses."""

from collections import Counter
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys

from check_raw_rfc_audit_batch import AREA,TAGS
from check_raw_rfc_lifetime_service import AREA as HIST,checked_context
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from packed_digit_runs import require
from rank_page_cover import Directory,split_size
from raw_rfc_audit_batch import frontier,ordinary_cells,check_compact,verify_shared,verify_originals,serve,claimed_work
from rfc_catalog_query import inclusion_path


def refused(f):
    try:f()
    except (ValueError,AssertionError,IndexError):return
    raise ValueError("accepted a modified old RFC proof")


def exhaustive():
    checked=0
    for n in range(1,11):
        raw=[str(i%4).encode() for i in range(n)]
        tree=Directory(TreeHash,True)
        for b in raw:tree.append_leaf(TreeHash.leaf(b))
        original=tree.at(n)
        class Partial:
            def __init__(self,w):
                self.n=n;self.w=w;self.fresh=0;self.leaves=0;self.memo={}
            def subroot(self,a,h):
                if (a,h) not in self.memo:
                    if not h&(h-1) and h>=self.w:out=original.subroot(a,h)
                    elif h==1:self.fresh+=1;self.leaves+=1;out=TreeHash.leaf(raw[a])
                    else:
                        k=split_size(h);self.fresh+=1
                        out=TreeHash.join(self.subroot(a,k),self.subroot(a+k,h-k))
                    self.memo[a,h]=out
                return self.memo[a,h]
        for mask in range(1<<n):
            qs=[i for i in range(n) if mask&(1<<i)];bodies=[raw[i] for i in qs];r=len(qs)
            paths=[inclusion_path(original,p) for p in qs]
            f=len(frontier(n,qs));distinct=len({pair for row in ordinary_cells(n,qs) for pair in row})
            require(distinct==(f+2*(r-1) if r else 0),"wrong native coordinate union")
            for w in (2,4,8):
                H,h=claimed_work(n,qs,w)
                for mode in ("compact","coordinates","ordinary"):
                    c=Partial(w);words=serve(c,qs,mode)
                    bound=H-(r if mode=="compact" else 0)
                    require(c.fresh<=2*bound+h and c.leaves<=bound,"excess stock recomputation")
                    if mode=="compact":view,forks=check_compact(n,original.root,qs,bodies,words)
                    else:view,forks=verify_shared(n,original.root,qs,bodies,words,distinct=mode=="coordinates")
                    require(view.ordinary(qs)==paths and forks==(f+r-1 if r else 0),"incorrect reconstructed standard path")
                    checked+=1
    return checked


def independent(public,blob):
    origin,note,calendar,n,root,qs=public
    size,_=checked_context(origin,calendar,note)
    _,dates,pins,_,_=decode(calendar)
    require(n in dates and pins[dates.index(n)]==root,"wrong externally linked old raw head")
    tag,bodies,words=decode(blob)
    if tag==TAGS["compact"]:cut,_=check_compact(n,root,qs,bodies,words)
    else:
        require(tag in (TAGS["ordinary"],TAGS["coordinates"]),"invalid independent role")
        cut,_=verify_shared(n,root,qs,bodies,words,distinct=tag==TAGS["coordinates"])
    paths=cut.ordinary(qs)
    if tag==TAGS["ordinary"]:
        require(paths==verify_originals(n,root,qs,bodies,words),"not the ordinary transferable bytes")
    return [size,[[p,b,b"".join(path)] for p,b,path in zip(qs,bodies,paths,strict=True)]]


def child(public,blob,deny=False):
    with TemporaryDirectory() as folder:
        r=subprocess.run([sys.executable,Path(__file__).resolve(),"--read"],input=encode([public,blob]),
                         cwd=folder,capture_output=True)
    if deny:
        require(r.returncode!=0,"accepted altered genuine signed query");return None
    require(r.returncode==0,r.stderr.decode(errors="replace")[-450:])
    return r.stdout


def actual(case):
    folder=AREA/case;n,root,qs=decode((folder/"old-request.cbor").read_bytes())
    origin="go" if case.startswith("go") else case
    _,_,_,_,_,note=config("go" if origin=="go" else "sabre")
    public=[origin,str(note.resolve()),(HIST/case/"original-calendar.cbor").read_bytes(),n,root,qs]
    wires={mode:(folder/(mode+".wire")).read_bytes() for mode in TAGS}
    replies=[child(public,v) for v in wires.values()]
    require(all(v==replies[0] for v in replies),"different full raw results or old RFC proof bytes")
    tag,bodies,words=decode(wires["compact"])
    child(public,encode([tag,[bodies[0]+b"!",*bodies[1:]],words]),True)
    child(public,encode([tag,bodies,words[32:]]),True)
    child(public,encode([tag,bodies,words+bytes(32)]),True)
    altered=list(public);altered[-1]=[qs[0],*qs]
    child(altered,wires["compact"],True)
    altered=list(public);calendar=decode(altered[2]);calendar[2][0]=bytes(32);altered[2]=encode(calendar)
    child(altered,wires["compact"],True)
    tag,bodies,words=decode(wires["ordinary"]);points=ordinary_cells(n,qs)
    native=[p for path in points for p in path]
    target=next(p for p in native if p not in set(frontier(n,qs)))
    old=bytearray(words)
    for i,p in enumerate(native):
        if p==target:old[32*i]^=1
    # The real compact boundary and all raw returned bytes remain untouched.
    child(public,encode([tag,bodies,bytes(old)]),True)
    return dict(case=case,actual_sources=3,negative_cases=6,original_request_positions=len(qs),
                externally_accepted_all_complete_path_and_body_sha256=sha256(replies[0]).hexdigest())


if __name__=="__main__":
    if sys.argv[1:]==["--read"]:
        public,blob=decode(sys.stdin.buffer.read());sys.stdout.buffer.write(encode(independent(public,blob)))
    elif sys.argv[1:]==["--finite"]:print(exhaustive())
    else:
        for case in sys.argv[1:]:
            result=actual(case);(AREA/case/"detached.json").write_text(json.dumps(result,indent=2)+"\n")
            print(case,result["negative_cases"],flush=True)
