"""Exercise deeper on-path references at their exact old issuance and replay the stock signed answer."""

import argparse
from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path

from bench_split_native_service import opened
from bench_vindex_dated_storage import Original
from check_causal_native_archive import authority
from check_matched_vindex_pages import CASES, save_report
from check_native_path_classes import audit
from check_shared_window_genesis import config
from check_signed_mpt_projection import AREA as SIDE, detached
from check_version_page_service import batches, load
from external_prefix_caps import decode, encode
from native66_shared_opening import prove as original
from native_bounded_proof import ordinary
from native_path_reference_proof import Bank, write
from packed_digit_runs import require
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive
from vindex_external_audit import verify_lookup


OUT = Path('tmp/native-path-classes-2026-11-24')


def run(case, *, sparse=False):
    loc,dates,rows,raw,posts,size,pins = load(case)
    h = NativePlan(loc)
    require(h.roots == pins, 'different original root history')
    dates_of = [None]*h.branch_rows
    by_date = [[] for _ in h.root_ids]
    for s,start in enumerate(h.branch_starts):
        for v,t in enumerate(h.site_epochs[s],start):
            by_date[t].append(v)
            dates_of[v] = t
    classes, exceptions, receipt = audit(h,by_date)
    output = (OUT/'sparse' if sparse else OUT)/case
    path = output/'archive'
    physical = write(h,classes,path,sparse=sparse)
    require(physical['words'] == 32*receipt['canonical_lower'] and sum(physical.values()) == path.stat().st_size,
            'physical digest count differs from the extraction certificate')
    public = {r-1:v for r,v in zip(h.root_ids,pins,strict=True) if 0 < r <= h.branch_rows}
    folder = SIDE/(case+'-16')
    template = decode((folder/'native.packet').read_bytes())
    require(template[0] == dates[-1] and template[1] == raw.at(dates[-1]).root and template[3] == pins[-1],
            'different signed issuance')
    issued = sorted({r[0] for r in template[5]+template[6]})
    offsets = Counter()
    channels = Counter()
    seal = sha256()
    with ExitStack() as st:
        db = opened(st,Archive(folder,loc,'rank-local',leaf_hashes=False,mapped=True,meter=False))
        old = opened(st,Original(loc,True))
        bank = opened(st,Bank(path,h.identity,public))
        require(db.map.tables['digests'][1] == 0, 'unpriced auxiliary native digests')
        def terminal(v, right):
            while v < db.j:
                v = db._children(v)[right]
            return db._leaf(v)[0]
        mandatory = set()
        for p,_,peer in exceptions:
            ks = tuple(sorted({terminal(peer,False), terminal(peer,True)}))
            for req in [(k,) for k in ks]+[ks]:
                mandatory.add((dates_of[p],req))
        schedule = [(0,[b'empty']),*batches(dates,posts,9217),*sorted(mandatory),(len(dates),issued)]
        corrupted = 0
        for e,ks in schedule:
            w,work = bank.prove(db,e,ks)
            plain,view,client = ordinary(pins[e],ks,w)
            require(plain == original(old,e,ks)[0] and work['descendant_frontiers'] == client['descendant_references'],
                    'different original proof or references')
            if (e,tuple(ks)) in mandatory:
                require(w[5] == 7 and work['descendant_frontiers'] > 0, 'targeted lookup missed its lower reference')
                bad = bytearray(w)
                bad[-1] ^= 1
                try:
                    ordinary(pins[e],ks,bytes(bad))
                except ValueError:
                    corrupted += 1
                else:
                    raise ValueError('altered native side was accepted')
            for k in ks:
                v,point = view.lookup(k,wire=True)
                verify_lookup(pins[e],k,v,point)
                offsets['positive' if v is not None else 'absent'] += 1
            seal.update(plain)
            offsets.update(work)
            offsets.update(transactions=1, proof_bytes=len(w), native_bytes=len(plain),
                           ordinary_verifier_joins=client['native_forks'])
            channels[w[5]] += 1
        signed = list(template)
        signed[4] = plain
        _,_,operator,offline = authority(case,dates)
        origin = 'go' if case in ('go','go49152') else case
        note = config('go' if origin == 'go' else 'sabre')[-1].resolve()
        accepted = detached(encode(signed),issued,origin,note,operator.resolve(),offline.resolve())
    save_report(output/'summary.json',dict(case=case,inputs=len(rows),epochs=len(dates),original_signed_size=size,
                bounds=receipt,physical=physical,observed=dict(offsets),modes=dict(channels),targeted=len(mandatory),
                rejected_changed_words=corrupted,ordinary_sha256=seal.hexdigest(),stock=accepted))
    print(case,receipt,dict(channels),len(mandatory),flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',choices=CASES)
    cli.add_argument('--sparse',action='store_true')
    args = cli.parse_args()
    run(args.case,sparse=args.sparse)
