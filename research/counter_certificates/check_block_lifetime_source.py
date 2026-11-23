"""Reopen actual BI and BG2 questions after independently licensed bounded-delay publications."""

import argparse
from hashlib import sha256
from dataclasses import replace
import json
from pathlib import Path

from block_lifetime_archive import Reader, pack_archive
from block_lifetime_source import Releases, read, read_registered, respond
from check_extended_source_queries import questions
from check_original_anchor_source import actual
from check_shared_window_service import wanted
import external_prefix_caps as wire
from margin_source import AREA as MARGIN
from multihead_repair_receiver import best_transport
from original_extension_indexes import build_case
from packed_digit_runs import require
import shared_manifest_source as carry


def check(case, covering=False, method="sqrt"):
    dates = [20, 144, 189] if case == 'go' else [16, 128, 464]
    out = Path('tmp/block-lifetime-2026-11-23')
    out.mkdir(exist_ok=True, parents=True)
    releases = Releases(2, covering=covering, method=method)
    stages = []
    old = []
    for n in dates:
        if n == 189:
            data = build_case(case, n, folder=MARGIN/'extension')
            epoch = len(data.views['ordinary']) - 1
            receipt = MARGIN/'extension'/case/str(n)/'published'/str(epoch)/'source.receipt'
            signed = data.signature
        else:
            data, epoch, receipt, signed = actual(case, n)
        manifests = carry.from_binary_job(data.trust, data.ordinary.job()[0])[:epoch]
        opened = carry.encode(manifests)
        pins = releases.accept(data.trust, data.host, data.notes, receipt, signed, opened)
        require(pins[-1].epoch == epoch and pins[-1].view.size == n, 'mistimed authorization')
        for e in range(epoch+1):
            held = releases.pin(e)
            require(held.view == data.views['ordinary'][e] and held.grouped == data.views['grouped'][e],
                    'changed independently issued auxiliary identity')
        require([releases.pin(e) for e in range(len(old))] == old, 'previously accepted root changed')
        old = [releases.pin(e) for e in range(epoch+1)]
        blob = pack_archive(releases.publisher)
        arc = Reader(blob)
        result = {}
        for kind in ('ordinary', 'grouped'):
            qs = [q for many in (True, False) for q in questions(data, kind, many) if q[0] <= epoch]
            common = qs[0][3]
            for e in range(1, epoch+1):
                pin = releases.pin(e)
                m = pin.view.size-1
                aux = pin.view.mapping if kind == 'ordinary' else pin.grouped.root
                qs.append([e, m, data.tree.at(m).root, common, max(0,m-5), m, True, aux])
            before_birth = []
            for e in range(epoch + 1):
                held = old[e]
                boundary = old[min(epoch,e + (e % 2))].view
                if boundary.size == held.view.size:
                    continue
                known_names = {k for frame in data.labels[:held.view.size] for k in frame}
                later = {k for frame in data.labels[held.view.size:boundary.size] for k in frame}
                if later - known_names:
                    aux = held.view.mapping if kind == 'ordinary' else held.grouped.root
                    before_birth.append([e,held.view.size,held.view.raw,min(later-known_names),0,held.view.size,True,aux])
            qs.extend(before_birth)
            expected = wanted(data, qs)
            require(all(not a for a in wanted(data,before_birth)), 'expected a historical absence')
            packets = [respond(arc,data,q,kind,covering_epoch=old[q[0]].cover_epoch) for q in qs]
            got = [read_registered(old[q[0]].commitment(),old[q[0]],q,p,kind) for q,p in zip(qs,packets,strict=True)]
            held = old[qs[-1][0]]
            try:
                read_registered(held.commitment(), replace(held,schedule=bytes(32)), qs[-1],packets[-1],kind)
            except ValueError:
                pass
            else:
                raise AssertionError('accepted a root presented under another release schedule')
            require(got == expected, 'different original raw answer')
            q = list(qs[-1])
            q[-1] = bytes(32)
            try:
                read(old[q[0]], q, packets[-1], kind)
            except ValueError:
                pass
            else:
                raise AssertionError('accepted a different independently held directory')
            for q, packet in zip(qs, packets, strict=True):
                held = old[q[0]]
                if held.cover_epoch > held.epoch:
                    bad = list(q)
                    bad[1:3] = [held.cover_view.size, held.cover_view.raw]
                    try:
                        read(held, bad, packet, kind)
                    except ValueError:
                        break
                    raise AssertionError('accepted a query past its original cutoff')
            result[kind] = dict(queries=len(qs),future_birth_absences=len(before_birth), answer=sha256(wire.encode(got)).hexdigest(),
                                response_bytes=len(best_transport(packets)[0]))
        stages.append(dict(cut=n, epoch=epoch, newly_authorized=len(pins), source_receipt=sha256(receipt.read_bytes()).hexdigest(),
                           opening_bytes=len(best_transport([receipt.read_bytes(),signed,opened])[0]),
                           archive_bytes=len(blob), scopes=result))
        print(case, n, stages[-1]['opening_bytes'], result['ordinary'], flush=True)
    suffix = '' if method == 'sqrt' else '-' + method
    (out/(case+('-cover' if covering else '')+suffix+'-deadlines.json')).write_text(json.dumps(stages,indent=2)+'\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('go','sabre'))
    parser.add_argument('--cover', action='store_true')
    parser.add_argument('--method', choices=('alon','sqrt','dyadic','linear','linear-density'), default='sqrt')
    args = parser.parse_args()
    check(args.case, args.cover, args.method)
