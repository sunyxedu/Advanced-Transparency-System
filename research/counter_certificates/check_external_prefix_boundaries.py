"""Verify whole RFC cut schedules and distinguish a wrong raw boundary from a wrong directory."""

from itertools import combinations
import json

import checkpoint_service as service
from ct_cold_disclosure import TreeHash
import external_prefix_boundaries as boundary
import external_prefix_caps as caps
from rank_page_cover import Directory
import rfc_source_batch as rfc


def headers_for(states, ctx):
    end = len(states)-1
    start = 0
    headers = []
    for j in reversed(range(end.bit_length())):
        if end & (1 << j):
            stop = start+(1 << j)
            span = caps.Span(start, stop, boundary.state_digest(ctx, states[start]), boundary.state_digest(ctx, states[stop]))
            root = caps.hashed(b"known cap", span.wire())*2
            headers.append(caps.Header(span, root, root))
            start = stop
    return headers


def main():
    ctx = caps.hashed(b"boundary reference")
    tree = Directory(TreeHash, True)
    for i in range(23):
        tree.append_leaf(TreeHash.leaf(bytes([i])))
    def canonical(n):
        return service.State(n, tree.at(n).root, caps.hashed(b"state", bytes([n])))
    verified = rejected = 0
    for n in range(1, 13):
        for count in range(n):
            for interior in combinations(range(1,n), count):
                states = [canonical(i) for i in (0, *interior, n)]
                headers = headers_for(states, ctx)
                wire = boundary.evidence(headers, states, tree)
                claim = boundary.check(ctx, headers, wire)
                assert claim == (states[0], *(states[h.span.hi] for h in headers))
                assert boundary.first_wrong_mapping(claim, canonical) is None
                verified += 1
                if len(headers) == 1:
                    continue
                # Recommit to an intermediate false original root. The held final
                # root is identical and the actual shared forest remains available.
                p = headers[0].span.hi
                altered = list(states)
                old = altered[p]
                altered[p] = service.State(old.size, caps.hashed(b"different input"), old.mapping)
                changed = headers_for(altered, ctx)
                try:
                    boundary.check(ctx, changed, boundary.evidence(changed, altered, tree))
                except ValueError:
                    rejected += 1
                else:
                    raise AssertionError("accepted an intermediate raw history incompatible with the final head")
    length = (1 << 64)-1
    assert sum(rfc.aligned_widths(0,length)) == length
    assert rfc.aligned_widths(length-1,length) == (1,)
    return dict(verified_schedules=verified, false_intermediate_roots_rejected=rejected)


if __name__ == "__main__":
    print(json.dumps(main(), sort_keys=True))
