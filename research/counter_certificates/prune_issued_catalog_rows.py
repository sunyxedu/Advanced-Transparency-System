"""Remove every unissued or unreachable old catalogue row without changing any issuer signature."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path

from bench_split_native_service import opened
from catalog_splice_epoch import peak_sizes
from catalog_splice_storage import Archive, LAYOUT
from check_catalog_splice_source import OUT, MODES
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import digest, query_packet
from packed_digit_runs import require
from rank_page_batches import Ed25519
from vindex_dated_storage import _packed, _rank, _write
from vindex_external_audit import SourceValues


def observed(folder, mode):
    trust = decode((folder/(mode+'.trust')).read_bytes())
    original,log = decode((folder/(mode+'.audit')).read_bytes())
    require(original == trust,'differently enrolled archive')
    # The last observed head alone does not license the earlier roots.
    heads = []
    for (msg,sig),_ in log:
        require(Ed25519().verify(trust[-1],msg,sig),'unapproved original derived root')
        tag,case,layout,mapper,t,raw,n,pins = decode(msg)
        require(tag == b'CAT-local-release-01' and [case,layout,mapper] == trust[:3],'different publication role')
        heads.append((t,n,pins))
    ident = sha256(encode([trust[:3],[m for (m,_),_ in log]])).digest()
    return ident,heads


def retained(db,heads,path,ident):
    tab = db.layout
    j = tab.config[1]
    live = bytearray(j)
    n = db.source.config[0]
    starts = [0]
    for h in range(n.bit_length()):
        starts.append(starts[-1]+(n >> h))
    addresses = {}
    for _,count,pins in heads:
        roots = db.query().peaks(count)
        require([digest(v) for v in roots] == pins,'old materialization does not serve its signed roots')
        a = 0
        for size,v in zip(peak_sizes(count),roots,strict=True):
            h = size.bit_length()-1
            index = starts[h]+(a >> h)
            require(addresses.setdefault(index,v.handle) == v.handle,'reused old time peak changed')
            if not v.handle&1:
                live[v.handle//2] = 1
            a += size
    # Proper handles were written in child-first order, even with global hash-consing.
    for i in reversed(range(j)):
        if live[i]:
            for side in ('left','right'):
                child = tab.number(side,i)
                if not child&1:
                    require(child//2 < i,'nonhistorical archive dependency')
                    live[child//2] = 1
    kept = [i for i,x in enumerate(live) if x]
    label = {old:new for new,old in enumerate(kept)}
    def handle(h):
        return h if h&1 else 2*label[h//2]
    sections = {k:_packed(tab.number(k,i) for i in kept) for k in ('counts','heights','lo','hi')}
    for side in ('left','right'):
        sections[side] = _packed(handle(tab.number(side,i)) for i in kept)
    mask = bytearray(starts[-1])
    for i in addresses:
        mask[i] = 1
    sections.update(body=(b''.join(tab.digest('body',i) for i in kept),[]),
                    level_starts=_packed(starts),rootmask=_rank(mask),
                    roots=_packed(handle(addresses[i]) for i in sorted(addresses)))
    disk = _write(path,LAYOUT,[ident,len(kept)],sections)
    return disk,len(kept),len(addresses)


def prune(case,mode):
    folder = OUT/case
    dest = folder/'retained'
    dest.mkdir(exist_ok=True)
    ident,heads = observed(folder,mode)
    with ExitStack() as st:
        raw = opened(st,SourceValues(folder,existing=True))
        getter = lambda p:raw.subroot(p,1)
        db = opened(st,Archive(folder/'common',folder/(mode+'.rows'),ident,raw_digest=getter))
        path = dest/(mode+'.rows')
        sections,kept,eligible = retained(db,heads,path,ident)
        require(path.stat().st_size == sum(sections.values()),'wrong emitted byte count')
        pruned = opened(st,Archive(folder/'common',path,ident,raw_digest=getter))
        tests = 0
        long = {(len(heads)-1)*i//9 for i in range(10)}
        for e,(t,n,pins) in enumerate(heads):
            a,b = db.query().peaks(n),pruned.query().peaks(n)
            require([digest(v) for v in b] == pins,'archival compaction changed older signed peaks')
            for k in {b'!absent-retained!', *([a[-1].head.lo[0]] if a else [])}:
                for latest in ((False,True) if e in long else (True,)):
                    require(query_packet(a,k,0,t,latest=latest) == query_packet(b,k,0,t,latest=latest),
                            'compaction changed the native authenticated raw window')
                    tests += 1
        result = dict(mode=mode,old_nodes=db.layout.config[1],retained_nodes=kept,eligible_roots=eligible,
                      every_issuance=len(heads),tests=tests,old_bytes=db.layout.size,bytes=path.stat().st_size,sections=sections)
    save_report(dest/(mode+'.json'),result)
    print(case,mode,result['old_bytes'],result['bytes'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case')
    cli.add_argument('--modes',nargs='+',choices=MODES,default=MODES)
    cli.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    arg = cli.parse_args()
    os.sched_setaffinity(0,{arg.core})
    for m in arg.modes:
        prune(arg.case,m)
