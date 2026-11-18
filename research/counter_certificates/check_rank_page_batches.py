"""Verify independent complete batches and the exact unfinished original batch."""

import argparse
from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json

from rank_page_batches import Batches, Block, Ed25519, MLDSA44, Original, Policy


def rejects(call):
    try:
        call()
    except (ValueError, AssertionError):
        return 1
    raise AssertionError('unexpectedly accepted original batch evidence')


def check(scheme):
    keys = [scheme.new_key() for _ in range(4)]
    p = Policy(sha256(b'original batch test').digest(), 8, scheme, [k for k, _ in keys])
    writer, roles, logs = Batches(p, 100, True), [], [[] for _ in keys]
    for index, (_, private) in enumerate(keys):
        def issue(batch, root, i=index, key=private):
            assert batch == len(logs[i])
            logs[i].append((root, scheme.sign(key, p.block_message(batch, root))))
        roles.append(Batches(p, 100, False, issue))
    inputs = [i.to_bytes(2,'big') for i in range(36)]
    cuts, counts = {}, Counter()
    for blob in inputs:
        writer.append(blob)
        for role in roles:
            role.append(blob)
            assert role.roots() == writer.roots()
        n = writer.count
        cuts[n] = p.anchor(n, writer.roots())
    certs = []
    for j in range(len(writer.blocks)):
        root = logs[0][j][0]
        assert all(log[j][0] == root for log in logs)
        certs.append(Block(j, root, tuple((i, log[j][1]) for i, log in enumerate(logs) if i != j%4)))
    for n, anchor in cuts.items():
        roots = writer.archived_roots(n)
        for i in sorted({0,n//2,n-1}):
            j = i//p.size
            votes = (certs[j],) if j<n//p.size else ()
            opening = writer.open(n, i, inputs[i])
            reader = Original(p,n,anchor,roots,votes,1)
            reader.open(opening, inputs[i])
            reader.finish()
            counts['complete' if votes else 'partial'] += 1
            counts['wrong_object'] += rejects(lambda: reader.open(opening,b'other object'))
        if n>=p.size:
            c = certs[0]
            for bad in (replace(c, votes=c.votes[:2]), replace(c, root=bytes(32)),
                        replace(c, votes=(c.votes[0],c.votes[0],c.votes[1]))):
                counts['rejected_votes'] += rejects(lambda: Original(p,n,anchor,roots,(bad,),1))
        if n//p.size<len(certs):
            counts['future_block'] += rejects(lambda: Original(p,n,anchor,roots,(certs[n//p.size],),1))
    return dict(scheme=scheme.name.decode(), cuts=len(cuts), blocks=len(certs), checks=dict(counts),
                signature_bytes=scheme.sig_bytes, public_key_bytes=scheme.key_bytes, timing_run=False)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ml-dsa', action='store_true')
    print(json.dumps(check(MLDSA44() if parser.parse_args().ml_dsa else Ed25519()), indent=2))
