"""Independently disprove every cheaper height-capped old cut at real historical cumulative roots."""

import argparse
from collections import Counter, defaultdict
from contextlib import ExitStack
from hashlib import sha256
import os

from bench_split_native_service import opened
from catalog_splice_storage import Archive
from check_catalog_splice_source import OUT
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode
from issued_catalog_splice import multiway
from ordered_catalog_receipt import _decode,_encode
from packed_digit_runs import require
from prune_issued_catalog_rows import observed
from single_catalog_splice import limit,verify
from vindex_external_audit import SourceValues


def expanded_stop(base,depth):
    stops = set()
    for side,root in base:
        if side:
            continue
        pending = [(root,depth)]
        while pending:
            v,d = pending.pop()
            if not d or v.head.n == 1:
                stops.add(v)
            else:
                require(v.left is not None and v.right is not None,'missing alternative cut descendants')
                pending.extend(((v.right,d-1),(v.left,d-1)))
    return stops


def backward(base,cap,extra):
    """Place allowed subtrees from the right. Only the last chosen piece in each base block costs zero."""
    choices = defaultdict(list)
    first = 0
    for _,root in base:
        end = first+root.head.n
        stack = [(root,first,0)]
        while stack:
            v,i,d = stack.pop()
            stop = i+v.head.n
            if v.head.height <= cap:
                choices[i].append((stop,v.head.height,int(stop != end)))
            if d < extra and v.head.n > 1:
                require(v.left is not None and v.right is not None,'missing authenticated counterfactual subtree')
                stack.extend(((v.left,i,d+1),(v.right,i+v.left.head.n,d+1)))
        first = end
    starts = sorted(choices,reverse=True)
    best = []
    for e in range(extra+1):
        cur = {first:1 << cap}
        best.append(cur)
        for i in starts:
            latest = -1
            for stop,h,fee in choices[i]:
                if fee <= e and stop in best[e-fee]:
                    latest = max(latest,((best[e-fee][stop] >> h)-1) << h)
            if latest >= i:
                cur[i] = latest
    return best[-1].get(0,-1)


def compare(case,mode):
    folder = OUT/case
    ident,heads = observed(folder,mode)
    _,tape = decode((folder/(mode+'.audit')).read_bytes())
    pops = Counter()
    examples = []
    actual_bytes = additional = certified_size = 0
    with ExitStack() as st:
        source = opened(st,SourceValues(folder,existing=True))
        db = opened(st,Archive(folder/'common',folder/(mode+'.rows'),ident,
                               raw_digest=lambda i:source.subroot(i,1)))
        nold = 0
        old = []
        for (t,n,pins),(_,receipt) in zip(heads,tape,strict=True):
            q = db.query()
            incoming = [q.at(2*i+1) for i in range(nold,n)]
            require(verify(nold,old,incoming,receipt,mode,claimed=pins)[0] == pins,'unissued height-capped update')
            if incoming and old:
                genuine = q.peaks(nold)[0]
                actual_old,sides = _decode(old,receipt)[0]
                fresh = sorted(incoming,key=lambda v:v.head.lo)
                base = multiway([actual_old],fresh)
                gain = len(sides)+len(fresh)-len(base)
                pops[gain] += 1
                require(gain >= 0,'old certificate crossed an interior source coordinate')
                actual_bytes += len(receipt)
                if gain:
                    # A separate, noninteractive receipt prices the independent optimum check.
                    whole = multiway([genuine],fresh)
                    require(len(whole) == len(base),'wrong original largest pieces')
                    witness = _encode([genuine],expanded_stop(whole,gain-1))
                    alternate = _decode(old,witness)[0][0]
                    admissible = multiway([alternate],fresh)
                    require(len(admissible) == len(base) and backward(admissible,limit(n,mode[7:]),gain-1) < 0,
                            'a strictly cheaper compatible native cut fits the height cap')
                    additional += len(witness)
                    certified_size += len(receipt)
                    examples.append(dict(raw=t,extra=gain,actual=len(receipt),certificate=len(witness),
                                         sha256=sha256(witness).hexdigest()))
            nold,old = n,pins
    result = dict(case=case,mode=mode,actual_releases=len(heads),changing_with_prior=sum(pops.values()),
                  histogram=dict(pops),actual_cut_bytes=actual_bytes,expanded_issuance_actual_bytes=certified_size,
                  optional_minimality_certificate_bytes=additional,expansions=examples)
    save_report(folder/(mode+'-optimality.json'),result)
    print(case,mode,dict(pops),additional,flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case')
    p.add_argument('--modes',nargs='+',default=('single-cap2','single-cap4'))
    p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    opts = p.parse_args()
    os.sched_setaffinity(0,{opts.core})
    for m in opts.modes:
        compare(opts.case,m)
