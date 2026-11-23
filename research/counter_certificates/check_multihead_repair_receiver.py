"""Deliver the same signed Go and CT historical requests to isolated verifiers across coding and literal controls."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_component_rs_multicast import cache
from check_shared_native_histories import obtain
from check_shared_window_genesis import config
from check_shared_window_service import wanted
import external_prefix_caps as caps
from licensed_record_projection import encode_positions
from multihead_pascal_service import JointOrigin, extract, origin_pool
from multihead_repair_receiver import best_transport, read, transport
from pascal_source_sheets import Blobs
from prefix_moment_archive import ROOT, LIB
from public_repair_service import field_bytes, sheet_wire, unwire, wire
import shared_window_codec as codec
from shared_window_genesis import record_tape
from shared_window_service import pack_questions, read_questions, release

ARMS = ('pascal', 'component-rs', 'unshared-sheets', 'all-raw', 'union-patch', 'personal-patch', 'personal-sheet')


def seal(folder, name, objects):
    choices = []
    for layout, obj in enumerate(objects):
        encoded, method = best_transport(obj)
        assert transport(encoded) == obj
        choices.append((encoded, method, layout))
    encoded, method, layout = min(choices, key=lambda a: len(a[0]))
    (folder / name).write_bytes(encoded)
    return dict(bytes=len(encoded), codec=method, layout=layout, sha256=sha256(encoded).hexdigest())


def patches(scope, ids, source):
    points = sorted(ids)
    bitmap = encode_positions(scope, points)
    rows = [source[i] for i in points]
    return [[bitmap, k, record_tape(rows, k)] for k in range(3)]


def directory(case):
    return ROOT/(case+('144' if case=='go' else '464'))


def prepare(case):
    repo = directory(case)
    out = repo/'multi-detached'
    out.mkdir(exist_ok=True)
    s = obtain(case, 144 if case == 'go' else 464)
    dates = [v.size for v in s.views['ordinary'][1:]]
    plan, caches = cache(s, dates)
    p = unwire((repo/'multi-head.public').read_bytes())
    rs = unwire((repo/'multi-component-rs.public').read_bytes())
    assert p[1] == rs[1] == dates and p[2][1] == rs[2][1] == plan and p[3] == rs[3]
    origin = p[3]
    checked_origin = JointOrigin(s.trust.origin, dates, *origin, s.notes)
    (out/'calendar').write_bytes(caps.encode(dates))
    src = Blobs(s.raw)
    sheets = [sheet_wire(n, src.sheet(n, location=r, lanes=k, payload=m)) for n, z, k, r, m in plan]
    damage = [holes | {wrong} for holes, wrong, _ in caches]
    def batch(body):
        return [b'HCbatch1', dates, body, origin]
    report = {'pascal': seal(out, 'pascal', [p]), 'component-rs': seal(out, 'component-rs', [rs]),
              'unshared-sheets': seal(out, 'unshared-sheets', [batch(['sheets', sheets])]),
              'all-raw': seal(out, 'all-raw', [batch(['full', k, record_tape(s.raw, k)]) for k in range(3)]),
              'union-patch': seal(out, 'union-patch',
                                  [batch(['patch', v]) for v in patches(dates[-1], set.union(*damage), s.raw)])}
    clients = []
    for j, (n, (holes, wrong, guess)) in enumerate(zip(dates, caches, strict=True)):
        known = sorted(set(range(n)) - holes)
        local = caps.encode([b'HRcache1', n, encode_positions(n, known), [guess[i] for i in known]])
        (out/f'{n}.cache').write_bytes(local)
        def personal(body):
            return [b'HCsolo01', n, body, checked_origin.at(n)]
        item = dict(n=n, erased=len(holes), wrong=wrong, cache_bytes=len(local),
                    source_payload_bytes=sum(map(len,s.raw[:n])), rfc_nodes=len(checked_origin.at(n)[1])//32)
        item['personal-patch'] = seal(out, f'{n}-personal-patch',
                                      [personal(['patch', v]) for v in patches(n, damage[j], s.raw)])
        item['personal-sheet'] = seal(out, f'{n}-personal-sheet', [personal(['sheet', sheets[j]])])
        queries = [q for q in s.requests['ordinary'] if q[0] <= j+1]
        for role in ('ordinary', 'grouped'):
            q = queries if role=='ordinary' else [[*v[:-1], release(role,s.views[role][v[0]])[2]] for v in queries]
            request = codec.encode(pack_questions(q))[0]
            gold = wanted(s, q)
            digest = caps.encode([sha256(caps.encode(v)).digest() for v in gold])
            (out/f'{n}-{role}.query').write_bytes(request)
            (out/f'{n}-{role}.expected').write_bytes(digest)
            item[role] = dict(queries=len(q), outputs=sum(map(len,gold)), query_bytes=len(request))
        clients.append(item)
    result = dict(methods=report, clients=clients, native_node_words=len(origin[1])//32,
                  signed_size=checked_origin.n, union_positions=len(set.union(*damage)), plan=plan)
    (out/'prepared.json').write_text(json.dumps(result, indent=2)+'\n')
    return result


def verify(case, role, n):
    out = directory(case)/'multi-detached'
    store, _, _, wasm, reader, verifier = config(case)
    checks = {}
    with TemporaryDirectory() as temp:
        tmp = Path(temp)
        for f in (LIB, store/'trust', wasm, reader, verifier):
            link = tmp/f
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(f.resolve())
        for arm in ARMS:
            name = f'{n}-{arm}' if arm.startswith('personal-') else arm
            path = out/name
            command = [sys.executable, Path(__file__).with_name('multihead_repair_receiver.py').resolve(),
                       case, role, str(n), (out/'calendar').resolve(), (out/f'{n}-{role}.query').resolve(), path.resolve()]
            if arm != 'all-raw':
                command.extend(['--cache', (out/f'{n}.cache').resolve()])
            proc = subprocess.run(command, cwd=tmp, capture_output=True)
            if proc.returncode:
                raise RuntimeError(f'{arm} at {n}: '+proc.stderr.decode())
            assert proc.stdout == (out/f'{n}-{role}.expected').read_bytes()
            checks[arm] = dict(answer=sha256(proc.stdout).hexdigest(), packet=sha256(path.read_bytes()).hexdigest())
    (out/f'{n}-{role}.checked').write_text(json.dumps(checks, indent=2)+'\n')


def negative(case):
    out = directory(case)/'multi-detached'
    dates = caps.decode((out/'calendar').read_bytes())
    n = dates[0]
    cache_data = (out/f'{n}.cache').read_bytes()
    packet = transport((out/'pascal').read_bytes())
    q = read_questions(codec.decode((out/f'{n}-ordinary.query').read_bytes()))
    # One real positive-extent pin suffices to expose a changed auxiliary or raw root.
    query = [next(v for v in q if v[0] and v[1])]
    def rejected(obj, *, old=query, calendar=dates):
        try:
            read(case, 'ordinary', calendar, n, old, wire(obj), cache_data, 1)
        except ValueError:
            return
        raise AssertionError('altered history accepted')
    for part in (2, 7):
        old = deepcopy(query)
        old[0][part] = bytes(32)
        rejected(packet, old=old)
    rejected(packet, calendar=dates+[dates[-1]+1])
    changed = deepcopy(packet)
    changed[3][1] = bytes(32) + changed[3][1][32:]
    rejected(changed)
    changed = deepcopy(packet)
    header = changed[3][0]
    if type(header) is bytes:
        changed[3][0] = b'bad checkpoint'
    else:
        header[3] = b'invalid signature'
    rejected(changed)
    changed = deepcopy(packet)
    changed[2][2][0] = changed[2][2][0][:-8]
    rejected(changed)
    changed = deepcopy(packet)
    changed[2][2][0] = bytes(x ^ 1 for x in changed[2][2][0][:8]) + changed[2][2][0][8:]
    rejected(changed)
    # Keep all stream lengths intact while shifting the claimed payload endpoint.
    _, extent, sheet = extract(packet[2], 0)
    profile = list(packet[2][1][0])
    profile[1] = extent+1
    single = [b'HQmult01', [n], [b'HQunion1',[profile],
              [field_bytes(reversed(v)) for v in [*sheet['tags'], sheet['payload']]]], None]
    # Rebuild the native multicheckpoint framing for this standalone request.
    s = obtain(case, dates[-1])
    single[-1] = origin_pool(s, [n])
    rejected(single, calendar=[n])
    return 8


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('case', choices=('go','sabre'))
    p.add_argument('operation', choices=('prepare','verify','negative'))
    p.add_argument('role', nargs='?', choices=('ordinary','grouped'))
    p.add_argument('end', nargs='?', type=int)
    a = p.parse_args()
    if a.operation == 'prepare':
        print({k:v['bytes'] for k,v in prepare(a.case)['methods'].items()})
    elif a.operation == 'verify':
        verify(a.case, a.role, a.end)
    else:
        print(negative(a.case))
