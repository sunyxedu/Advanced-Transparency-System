"""Compare the streaming timing receivers with independent native old and future roots."""

from ct_cold_disclosure import TreeHash
from length_hidden_append import make as fixed
from optimal_posting_guards import make as guarded
from posting_append_controls import count_proof, known_count_proof, position_proofs
from posting_receive_cost import dates_frame, receive, transports, unpack
from rank_page_cover import Directory
from reusable_posting_controls import full_runs
from universal_posting_append import make
from vindex_history import leaf


def test():
    ps = [7 + 3 * i + i // 17 for i in range(120)]
    archive = Directory(TreeHash, True)
    for p in ps:
        archive.append_leaf(leaf(p))
    calls = 0
    capacity_failures = 0
    for n in (1, 2, 3, 5, 11, 17, 31, 32, 63, 72):
        old = archive.at(n)
        end = ps[n]
        asks = [(ps[n+2], ps[n:n+2], archive.at(n+2).root),
                (ps[n+6], ps[n+2:n+6], archive.at(n+6).root)]
        formats = [('upa', make(old, ps, 6)), ('stock-upa', make(old, ps, 6)),
                   ('counted', count_proof(old, ps)), ('counted', guarded(old, ps, 6, counted=True)),
                   ('counted', guarded(old, ps, 6, counted=True, ordinal_start=0)),
                   ('counted', make(old, ps, 6, counted=True)), ('known', known_count_proof(old)),
                   ('each', dates_frame([fixed(old, ps, 2), guarded(archive.at(n+2), ps, 4)]))]
        formats.extend(('fixed', p) for p in (fixed(old, ps, 6), guarded(old, ps, 6), guarded(old, ps, 6, ordinal_start=0)))
        formats.extend(('packed', p) for p in (*position_proofs(old, ps, 0, end), full_runs(ps,n)))
        for mode, proof in formats:
            wire = b'\0' + proof if proof else b''
            assert receive(old.root, end, asks, mode, wire, n if mode == 'known' else None)[0] == asks[-1][-1]
            try:
                receive(bytes(32), end, asks, mode, wire, n if mode == 'known' else None)
            except ValueError:
                pass
            else:
                raise AssertionError('accepted another old digest')
            calls += 1
        limited = b'\0' + make(old, ps, 1)
        try:
            receive(old.root, end, asks, 'counted', limited)
        except ValueError:
            capacity_failures += 1
    for raw in (b'', b'short', bytes(range(251)) * 11):
        for wire, _ in transports(raw):
            assert unpack(wire) == raw
    assert capacity_failures
    print(dict(accepted_real_wires=calls, wrong_root_rejections=calls, finite_caps_rejected_for_count=capacity_failures))


if __name__ == '__main__':
    test()
