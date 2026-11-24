"""Verify the time-spaced singleton packing using the already issued local VIndex test log."""

from base64 import b64decode
from dataclasses import asdict
import json
import subprocess

from check_ct_certified_service import policy
from check_shared_window_genesis import config
from check_signed_aided_archive import stock
from check_signed_native_hard import BASE, ORIGIN, audit_output_prefixes, read_packet, scope_fields, service_packet
from coded_singleton_cones import best_bound, cone, pruned_bound, requests
from ct_cold_disclosure import TreeHash
import external_prefix_caps as cbor
from native_archive_orbit import boundaries, reverse_bits
from native_signed_archive import Issued, layout, temporal
from public_repair_service import unwire
from rank_page_cover import Directory


def remaining(history, warm, end, j, i, depth):
    if depth == 0 or temporal(history[j][i], end)[1] in warm:
        return 0
    left = remaining(history, warm, end, j-1, 2*i, depth-1)
    right = remaining(history, warm, end, j-1, 2*i+1, depth-1)
    return 1 + left + right


def check(height=8):
    size = 1 << height
    base = BASE / str(size)
    folder = base / 'batch1'
    keys, bits = layout(height)
    slots = dict(zip(keys, range(size), strict=True))
    rows = cbor.decode((base / 'rows.cbor').read_bytes())
    note = (base / 'input.note').read_bytes()
    signed = json.loads(subprocess.check_output([base/'build/raw-issuer', 'verify', base/'input.key'], input=note))
    assert signed['Origin'] == ORIGIN and signed['Size'] == len(rows) == 5*size
    terminal = note, len(rows), b64decode(signed['Hash'], validate=True)
    raw = Directory(TreeHash, True)
    for row in rows:
        raw.append_leaf(TreeHash.leaf(row))
    assert raw.root() == terminal[2]

    _, trust, _, wasm, driver, _ = config('go')
    mapped = []
    with policy(driver, wasm, trust.policy) as project:
        for start in range(0, len(rows), 64):
            batch = project(rows[start:start+64])
            assert all(len(output) == 1 for output in batch)
            mapped.extend(slots[output[0]] for output in batch)
    assert mapped == [*range(size), *([reverse_bits(i, height) for i in range(size)] * 4)]

    original = unwire((folder/'stock.wire').read_bytes())
    old, start = Issued(height), 0
    contexts, pins, anchor = {}, [], []
    for frame in original:
        end = frame['Size']
        m, r = old.append(rows[start:end], mapped[start:end])
        ref = frame['Windows'][keys[0].decode()]
        binding = b64decode(ref['Keys'], validate=True).split(b'\n\n', 1)[1]
        assert scope_fields(binding) == (end, r, m) and raw.at(end).root == r
        assert (frame['Map'],frame['Raw']) == (m.hex(),r.hex())
        contexts[end] = r, m, binding
        pins.append(dict(Size=end, Raw=r.hex(), Map=m.hex()))
        anchor.append(dict(**pins[-1], Windows={keys[0].decode(): ref}))
        start = end
    assert start == len(rows)
    offline, output_key = (base/'build/offline').resolve(), (folder/'output.key').resolve()
    origin = stock(pins, anchor, offline, output_key)

    # The geometry is checked on the original native digest values. A whole
    # warm snapshot would be extra side information beyond the held old root.
    warm = {temporal(history, 2*size)[1] for layer in old.hist[1:-1] for history in layer}
    public = {head for row in old.hist[0] for _, leaf, posting, _ in row for head in (leaf, posting)}
    public.update(head for raw_root, map_root, _ in contexts.values() for head in (raw_root, map_root))
    native_frames, results = {}, []
    for budget in (height+1, 2*height):
        for disjoint in (False, True):
            plan = best_bound(height, 2*size, budget, disjoint_paths=disjoint)
            hidden, path_outputs, costs = set(), set(), []
            body_bytes = wire_bytes = 0
            for t, slot, targets in requests(height, 2*size, plan.depth, disjoint_paths=disjoint):
                end = size + t + 1
                r, m, binding = contexts[end]
                for root in targets:
                    costs.append(remaining(old.hist, warm, end, *root, plan.depth))
                    for j, i, birth in cone(height, t, root, plan.depth):
                        _, value, actual = temporal(old.hist[j][i], end)
                        assert actual == size + birth and value not in hidden
                        hidden.add(value)
                path_outputs.update(temporal(old.hist[j][slot >> j], end)[1] for j in range(1, height+1))
                positions = [p for p in old.posts[slot] if p < end]
                sides = [temporal(old.hist[j][i], end)[1] for j, i in sorted(boundaries(height, [slot]))]
                packet, _, _ = service_packet(note, raw, rows, end, [positions], sides, binding)
                frame, answer, path = read_packet(keys, bits, (end, [slot], r, m), packet, terminal)
                assert path == height and answer == (tuple((p, rows[p]) for p in positions),)
                assert native_frames.setdefault((end,slot), frame) == frame
                wire_bytes += len(packet)
                body_bytes += sum(len(rows[p]) for p in positions)
            assert len(hidden) == plan.roots * ((1 << plan.depth)-1) and hidden.isdisjoint(public)
            assert not disjoint or hidden.isdisjoint(path_outputs)
            results.append(dict(T=budget, disjoint_paths=disjoint, **asdict(plan),
                                distinct_hidden=len(hidden), already_at_warm=len(warm & hidden),
                                words_with_full_warm=pruned_bound(costs, plan.queries*budget),
                                original_record_bytes=body_bytes, complete_response_bytes=wire_bytes))
    verified = list(native_frames.values())
    held = [{key: frame[key] for key in ('Size','Map','Raw')} for frame in verified]
    return dict(test_issuer=ORIGIN, approved_wasm=trust.policy.hex(), raw_records=len(rows),
                history=audit_output_prefixes(original), authenticated_original=origin,
                singleton_answers=stock(held, verified, offline, output_key), arms=results)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
