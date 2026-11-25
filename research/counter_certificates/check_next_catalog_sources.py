"""Apply two-stage and causal merge schedules to adjacent peaks of genuine audited checkpoint histories."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from bench_split_native_service import opened
from catalog_splice_epoch import peak_sizes
from catalog_splice_storage import Archive
from check_catalog_splice_source import OUT, ZIP
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode, encode
from issued_catalog_splice import multiway
from next_catalog_splice import causal, solve
from ordered_catalog_receipt import digest,merge_packet,proposed_packet,verify_merge,verify_proposed
from ordered_catalog_splice import splice
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_external_audit import SourceValues


def read(trust,msg,sig,indices,body):
    require(Ed25519().verify(trust[-1],msg,sig),'unapproved source checkpoint')
    tag,case,mode,policy,_,_,n,peaks = decode(msg)
    require(tag == b'CAT-local-release-01' and [case,mode,policy] == trust[:3]
            and len(peaks) == len(peak_sizes(n)), 'different original merge registration')
    i,j,k = indices
    require(0 <= k < len(peaks) and j == k+2 and i == k+1 and j < len(peaks),
            'unrelated old adjacent chronological scopes')
    flag,mid,root,h1,h2,one,two = decode(body)
    v = verify_merge if flag == 0 else verify_proposed
    require(flag in (0,1),'wrong old merge shape')
    _,a = v([peaks[i],peaks[j]],one,result=mid,height=h1)
    _,b = verify_merge([mid,peaks[k]],two,result=root,height=h2)
    return a+b-4


def run(case,mode,maximum,calls):
    folder = OUT/case
    authority = folder/(mode+'.trust')
    trust = decode(authority.read_bytes())
    supplied,log = decode((folder/(mode+'.audit')).read_bytes())
    require(supplied == trust,'unrelated merge origin')
    ident = sha256(encode([trust[:3],[m for (m,_),_ in log]])).digest()
    candidates = {}
    for e,((msg,_),_) in enumerate(log):
        n = decode(msg)[6]
        sizes = peak_sizes(n)
        for k in range(len(sizes)-2):
            part = sizes[k:k+3]
            if sum(part) <= maximum:
                candidates.setdefault((sum(sizes[:k]),*part),(e,[k+1,k+2,k]))
    items = list(candidates.values())
    selected = sorted({(len(items)-1)*i//max(1,calls-1) for i in range(calls)}) if items else []
    stats = {arm:Counter() for arm in ('minimum-height','causal','two-stage')}
    chosen = []
    examples = []
    with ExitStack() as st:
        raw = opened(st,SourceValues(folder,existing=True))
        db = opened(st,Archive(folder/'common',folder/(mode+'.rows'),ident,raw_digest=lambda p:raw.subroot(p,1)))
        for idx in selected:
            e,point = items[idx]
            (msg,sig),_ = log[e]
            _,_,_,_,_,_,n,pins = decode(msg)
            ns = db.query().peaks(n)
            a,b,c = [ns[i] for i in point]
            require([digest(x) for x in (a,b,c)] == [pins[i] for i in point],'wrong published peak material')
            opt,final,a1,a2,cert = solve(a,b,c)
            z_opt = cert['total_joins']-2
            item = dict(epoch=e+1,indices=point,sizes=[x.head.n for x in (a,b,c)],
                        three_way_pieces=cert['unavoidable_original_splits']+3,arms={})
            for arm in stats:
                if arm == 'two-stage':
                    mid,end,one,two = opt,final,a1,a2
                else:
                    mid,one = splice(a,b) if arm == 'minimum-height' else causal(a,b)
                    end,two = splice(mid,c)
                flag = int(arm != 'minimum-height')
                w = proposed_packet(a,b,one,mid) if flag else merge_packet(a,b,one)
                body = encode([flag,digest(mid),digest(end),mid.head.height,end.head.height,w,merge_packet(mid,c,two)])
                opened_splits = read(trust,msg,sig,point,body)
                require(opened_splits == len(one)+len(two)-4 and opened_splits >= z_opt
                        and (arm != 'causal' or 2*opened_splits <= 3*z_opt),'false two-stage old-root price')
                info = dict(splits=opened_splits,joins=opened_splits+2,first_pieces=len(one),second_pieces=len(two),
                            lookup_height=mid.head.height,bytes=len(body),zstd=len(ZIP.compress(body)))
                stats[arm].update(info)
                item['arms'][arm] = info
                if idx in (selected[0],selected[-1]):
                    examples.append([msg,sig,point,body])
            chosen.append(item)
    path = folder/'two-stage-receipts.cbor'
    path.write_bytes(encode(examples))
    accepted = json.loads(subprocess.check_output([sys.executable,__file__,'--read',str(authority),str(path)]))
    require(len(accepted) == len(examples),'missing detached two-stage audit')
    result = dict(case=case,source=mode,eligible=len(items),tested=len(chosen),max_rows=maximum,
                  arms={k:dict(v) for k,v in stats.items()},examples=chosen,detached=len(accepted))
    save_report(folder/'two-stage-witnesses.json',result)
    print(case,len(chosen),{k:(v['splits'],v['zstd']) for k,v in stats.items()},flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case',nargs='?')
    p.add_argument('--mode',default='published-splice')
    p.add_argument('--maximum',type=int,default=2048)
    p.add_argument('--calls',type=int,default=48)
    p.add_argument('--read',nargs=2,type=Path)
    args = p.parse_args()
    if args.read:
        trusted,packets = [decode(f.read_bytes()) for f in args.read]
        print(json.dumps([read(trusted,*x) for x in packets]))
    else:
        run(args.case,args.mode,args.maximum,args.calls)
