"""Check original raw records, gaps and histories with batch/cut quorum signatures."""

import argparse
from collections import Counter
from dataclasses import replace
import json

from certified_rank_source import Certification, Producer, Role, Suite
from check_rank_page_batches import rejects
from check_retained_fifo_source import records
import check_selective_raw as raw
from coarse_rank_source import Reader
from rank_page_batches import Block, Ed25519, MLDSA44


def check(scheme, mixed=False):
    original = raw.example_suite()
    keys = [scheme.new_key() for _ in range(4)]
    public = tuple(public for public,_ in keys)
    suite = Suite(original,scheme,public,mixed=mixed)
    reader_suite = Suite(original,scheme,public,mixed=mixed)
    writer = Producer(suite,raw.decode_labels)
    roles = [Role(suite,i,key,raw.decode_labels) for i,(_,key) in enumerate(keys)]
    blobs, cuts, counts = records(), [], Counter()

    def publish():
        complete = writer.index.tape.count//suite.rank.policy.size if suite.rank.policy.uses_auxiliary else 0
        if complete > len(suite.archive.blocks):
            counts['blocked_premature_cut'] += rejects(writer.prepare)
            assert writer.pending is None
        for i in range(len(suite.archive.blocks),complete):
            root = roles[0].blocks[i][0]
            assert all(role.blocks[i][0] == root for role in roles)
            votes = tuple((j,role.blocks[i][1]) for j,role in enumerate(roles) if j != i%4)
            suite.archive.add(Block(i,root,votes))
        cp = writer.prepare()
        for role in roles:
            assert role.prepare() == cp
            counts['independent_cuts'] += 1
        wrong = replace(cp,index=replace(cp.index,root=bytes(32)))
        for role in roles:
            counts['wrong_own_root'] += rejects(lambda: role.vote(wrong))
        votes = tuple(role.vote(cp) for role in roles if role.member != cp.sequence%4)
        blocked = Certification(suite.rank.policy,[(cp.identity(),votes[:2])])
        counts['incomplete_checkpoint'] += rejects(lambda: writer.accept(cp,blocked))
        packet = cp.identity(),votes
        writer.accept(cp,Certification(suite.rank.policy,[packet]))
        for role in roles:
            role.finish(cp)
        cuts.append((cp,packet))

    publish()
    publish()
    for i,blob in enumerate(blobs):
        writer.append(blob)
        for role in roles:
            role.append(blob)
        if i in (0,1,7,9,15,31,54,74,75):
            publish()
    final = cuts[-1][0]
    assert all(r.raw.index.facts is None and r.raw.index.tape.store is None for r in roles)
    if not suite.rank.policy.uses_auxiliary:
        assert all(not role.blocks for role in roles)
    del role, roles, keys
    writer.detach()
    query_keys = [raw.key_for(suite.config['mapper_id'],s) for s in (b'never',b'hot',b'future-only',b'',b'\0\xff')]
    for n,(cp,packet) in enumerate(cuts):
        client = Reader(reader_suite,Certification(reader_suite.rank.policy,[packet]))
        expected = raw.expanded(blobs[:cp.raw_count],suite)
        for key in query_keys:
            values = expected.get(key,[])
            proof = writer.latest(cp,key)
            assert proof['head']['selected'] == cp and proof['head']['extension'] is None
            assert client.latest(cp,key,proof) == (bool(values),values[-1] if values else None)
            counts['latest'] += 1
            counts['absent'] += not values
            for lo,hi in sorted({(0,0),(0,cp.raw_count),(cp.raw_count//3,cp.raw_count)}):
                packet_range = writer.range(cp,key,lo,hi)
                answer = client.range(cp,key,lo,hi,packet_range)
                assert answer == [v for v in values if lo <= v['raw_position'] < hi]
                counts['complete_ranges'] += 1
                if answer and counts['omitted_row'] < 10:
                    packet_range['records'].pop()
                    assert client.range(cp,key,lo,hi,packet_range) is None
                    counts['omitted_row'] += 1
            lo = cp.raw_count//2
            assert client.suffix_absence(cp,key,lo,proof) == all(v['raw_position']<lo for v in values)
            counts['suffixes'] += 1
        if cp.raw_count:
            at = cp.raw_count-1
            assert client.positional(cp,at,writer.positional(cp,at)) == blobs[at]
            counts['positional'] += 1
        if n:
            old,old_packet = cuts[n-1]
            pair = Reader(reader_suite,Certification(reader_suite.rank.policy,[old_packet,packet]))
            extension = writer.extension(old,cp)
            assert pair.extension(old,cp,extension) is True
            counts['extensions'] += 1
            if extension:
                a,b,path,*directory = extension['tape']
                altered = dict(extension,tape=(replace(a,full=bytes(32)),b,path,*directory))
                assert pair.extension(old,cp,altered) is None
                counts['wrong_full_roots'] += 1
                altered = dict(extension,tape=(a,b,(),*directory))
                assert pair.extension(old,cp,altered) is None
                if mixed:
                    altered = dict(extension,tape=(a,b,path,(*directory[0],bytes(32))))
                    assert pair.extension(old,cp,altered) is None
                    counts['wrong_directory_proofs'] += 1
            else:
                assert pair.extension(cp,old,None) is None
                counts['reversed_equal_raw'] += 1
    client = Reader(reader_suite,Certification(reader_suite.rank.policy,[cuts[-1][1]]))
    gap, old = writer.key_at(cuts[-2][0],query_keys[2])
    assert gap['key'] != query_keys[2]
    genuine = writer.index.prove(final.index,gap['slot'])
    bad = dict(slot=gap['slot'],index=genuine,row=writer.row_proof(final,old['row']['index']))
    counts['stale_genuine_gap'] += rejects(lambda: client.key(final,query_keys[2],bad))
    assert not reader_suite.archive.blocks
    result = dict(scheme=scheme.name.decode(),quorum='3/4',raw_records=len(blobs),rows=final.rows,
                slots=final.slots,objects=final.index.items,certified_batches=len(suite.archive.blocks),
                cuts=len(cuts),counts=dict(counts),timing_run=False)
    if mixed:
        result['directory_batches'] = final.index.items//suite.rank.policy.size
        result['auxiliary_enabled'] = suite.rank.policy.uses_auxiliary
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--ml-dsa', action='store_true')
    parser.add_argument('--mixed', action='store_true')
    args = parser.parse_args()
    print(json.dumps(check(MLDSA44() if args.ml_dsa else Ed25519(), args.mixed),indent=2))
