"""Round-trip the actual certificate bitmap and joint hash frontier at an old cut."""

from dataclasses import replace
from hashlib import sha256
import json

from check_rank_page_batches import rejects
from rank_page_batches import Batches, Block, Ed25519, Original, Policy
from rank_page_cover import Cover, verify_directory_extension


def check():
    scheme = Ed25519()
    keys = [scheme.new_key() for _ in range(4)]
    policy = Policy(sha256(b'mixed batch authentication').digest(), 2, scheme,
                    [public for public, _ in keys], directory_limit=10000)
    tape = Batches(policy, 10000, True)
    for i in range(8192):
        tape.append(i.to_bytes(2, 'big'))
    count = 8003
    roots = tape.archived_roots(count)
    anchor = policy.anchor(count, roots)
    targets = tuple(range(31))+(3210,)
    issued = {}

    def certificate(index):
        root = tape.blocks[index].manager.root
        votes = tuple((i, scheme.sign(key, policy.block_message(index, root))) for i, (_, key) in enumerate(keys))
        issued[index] = Block(index, root, votes)
        return issued[index]

    evidence = tape.authorization(count, targets, certificate)
    plan = Cover(count//policy.size, targets, 32, policy.certificate_bytes)
    assert tuple(issued) == plan.signed == (3210,) and len(evidence.authentication) == plan.cost == 449

    def reader(packet=evidence, endpoints=roots):
        return Original(policy, count, anchor, endpoints, packet, len(targets))

    original = reader()
    for index in targets:
        position = index*2
        blob = position.to_bytes(2, 'big')
        original.open(tape.open(count, position, blob), blob)
    rejects(lambda: reader().finish())
    original.finish()
    data = evidence.authentication
    mask_position = len(data)-policy.certificate_bytes
    def changed(pos):
        return data[:pos]+bytes([data[pos]^1])+data[pos+1:]
    malformed = [data[:-1], data+b'\0', changed(0), changed(mask_position), changed(len(data)-1)]
    bad = sum(rejects(lambda: reader(replace(evidence, authentication=blob))) for blob in malformed)
    for position in (0, -1):
        pairs = list(evidence.batches)
        pairs[position] = (pairs[position][0], bytes(32))
        bad += rejects(lambda: reader(replace(evidence, batches=tuple(pairs))))
    for pairs in (evidence.batches[::-1], evidence.batches[:-1]+evidence.batches[:1],
                  evidence.batches[:-1]+((count//policy.size, bytes(32)),)):
        bad += rejects(lambda: reader(replace(evidence, batches=pairs)))
    bad += rejects(lambda: reader(endpoints=replace(roots, directory=bytes(32))))
    small = tape.authorization(2, {0}, lambda i: None)
    assert len(small.authentication) == 0
    one = tape.archived_roots(2)
    first = Original(policy, 2, policy.anchor(2, one), one, small, 1)
    first.open(tape.open(2, 0, bytes(2)), bytes(2))
    first.finish()
    checks = 0
    directory = tape.directory
    for new in range(65):
        endpoint = directory.at(new)
        for old in range(new+1):
            before = directory.at(old)
            prefix_proof = endpoint.extension(old)

            def verify(packet):
                verify_directory_extension(policy.directory_domain, old, new, before.root, endpoint.root, packet)

            verify(prefix_proof)
            rejects(lambda: verify(prefix_proof+(bytes(32),)))
            if prefix_proof:
                rejects(lambda: verify((bytes(32), *prefix_proof[1:])))
            checks += 1
    return dict(completed_batches=count//2, original_position=count, target_count=len(targets),
                tree_openings=len(plan.linked), independent_certificates=len(plan.signed),
                root_table_bytes=40*len(targets), mixed_authentication_bytes=len(data),
                all_hash_authentication_bytes=Cover(plan.n, targets, 32, 7261).cost,
                all_certificate_bytes=policy.certificate_bytes*len(targets), rejected_packets=bad,
                prefix_pairs=checks, timing_run=False)


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))
