"""Measure required proof coordinates on an explicit legal dispersed-update family."""

from dataclasses import replace
import json

import check_selective_raw as raw
from check_live_row_source import rejects
from live_row_epoch import BatchedProducer
from live_row_source import Suite
from live_row_transition import Validated, prove


def check(size, epochs, bits):
    suite = Suite(raw.example_suite(), bits)
    writer = BatchedProducer(suite, raw.decode_labels)
    checker = Validated(suite, raw.decode_labels)
    labels = [i.to_bytes(4, 'big') for i in range(size)]
    ordered = sorted(labels, key=lambda l: raw.key_for(suite.config['mapper_id'], l), reverse=True)
    blobs = [raw.encode_record([label]) for label in ordered]
    writer.append_epoch(blobs)
    old = writer.publish()
    assert writer.hints and [writer.versions[i+2][-1] for i in range(size)] == list(range(3, 3*size+1, 3))
    checker.extend(suite.genesis, old, prove(writer, suite.genesis, old))
    nodes = old_paths = bit_siblings = suffix_paths = external = 0
    for e in range(epochs):
        writer.append_epoch(blobs[e::epochs])
        cp = writer.publish()
        witness = prove(writer, old, cp)
        checker.extend(old, cp, witness)
        if e == 0:
            rejects(lambda: checker.extend(old, replace(cp, flags=old.flags), witness))
            rejects(lambda: checker.extend(old, cp, replace(witness, old_paths=witness.old_paths[:-1])))
        assert len(witness.old_rows) == size//epochs+1
        assert len(witness.hints) == 2*size//epochs
        old_paths += len(witness.old_paths)
        nodes += writer.flags.last_nodes
        bit_siblings += len(witness.flags.siblings)
        suffix_paths += len(witness.raw_suffix)+len(witness.row_suffix)
        external += len(witness.old_rows)
        old = cp
    lower = ((size-1)//3)*(epochs.bit_length()-1)
    assert old_paths >= lower
    return dict(keys=size, epochs=epochs, page_bits=bits, copied_flag_nodes=nodes,
                external_rows=external, old_row_siblings=old_paths, forced_old_siblings=lower,
                flag_siblings=bit_siblings, suffix_siblings=suffix_paths)


if __name__ == '__main__':
    print(json.dumps([check(128, epochs, 16) for epochs in (1, 4, 8, 16, 64, 128)], sort_keys=True))
