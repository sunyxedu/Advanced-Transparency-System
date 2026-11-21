"""Cross-check burst execution and arbitrary-address multiproofs against dense native execution."""

from dataclasses import replace
from hashlib import sha256
import json
from random import Random

from .sparse_word_chunks import Layout, Memory, branch, radix_order, verify
from .word_program import WordProgram
from .word_sha256 import SHA256Program


def dense_root(layout, values):
    digests = [layout.leaf(v) for v in values]
    digests.extend([layout.default[0]]*((1 << layout.height)-len(values)))
    while len(digests) > 1:
        digests = [branch(digests[i],digests[i+1]) for i in range(0,len(digests),2)]
    return digests[0]


def rejected(call, *args):
    try:
        call(*args)
    except ValueError:
        return 1
    raise AssertionError('accepted incorrect memory evidence')


def main():
    rng = Random(5291)
    chunks = checks = 0
    for n in (1, 5, 32, 113):
        ops = [('SET_A',1)]
        for _ in range(50):
            ops.extend((('SET_B',rng.randrange(n)), (rng.choice(('STORE','LOAD','LOAD_B')),0),
                        ('SET_B',rng.randrange(127)), (rng.choice(('ADD','XOR','AND')),0)))
        ops.append(('HALT',0))
        program = WordProgram(9, n, n, tuple(ops))
        initial = tuple(rng.randrange(512) for _ in range(n))
        direct = program.run(initial, len(ops), capture=True)
        for budget in (1, 7, len(ops)):
            layout = Layout(program)
            memory = Memory(layout, initial)
            dense = list(initial)
            state = memory.state
            assert state.root == dense_root(layout, dense)
            while state.pc != len(ops)-1:
                proof = memory.advance(budget)
                next_state = verify(layout, state, proof, budget)
                assert memory.state == next_state
                for addr, write, (value,) in direct.execution.accesses[n+state.ticks:n+next_state.ticks]:
                    if write:
                        dense[addr] = value
                assert direct.execution.states[next_state.ticks] == (next_state.pc,next_state.a,next_state.b)
                assert next_state.root == dense_root(layout, dense)
                checks += rejected(verify, layout, state, replace(proof, siblings=proof.siblings+(False,)), budget)
                checks += rejected(verify, layout, state, replace(proof, old_values=(proof.old_values[0]^1,)+proof.old_values[1:]), budget)
                checks += rejected(verify, layout, state, replace(proof, slots=(len(proof.addresses),)+proof.slots[1:]), budget)
                state = next_state
                chunks += 1
            assert tuple(dense) == direct.memory and state.ticks == direct.steps

    maximum = (1 << 48)-1
    huge = WordProgram(48, maximum+1, 0, (('SET_B',maximum), ('SET_A',27), ('STORE',0),
                                          ('SET_A',0), ('LOAD',0), ('HALT',0)))
    layout = Layout(huge)
    bank = Memory(layout, ())
    old = bank.state
    proof = bank.advance(9)
    assert verify(layout, old, proof, 9).a == 27 and len(bank.nodes) == 49
    huge_nodes = len(bank.nodes)
    assert proof.addresses == (0,maximum) and len(proof.siblings) == 94

    hashes = []
    for raw in (b'', b'abc', bytes(range(65))):
        profile = SHA256Program(32, len(raw))
        layout = Layout(profile.program)
        bank = Memory(layout, profile.inputs(raw, sha256(raw).digest()))
        state = bank.state
        steps = pages = siblings = 0
        while state.pc != len(profile.program.program)-1:
            proof = bank.advance(1024)
            state = verify(layout, state, proof, 1024)
            steps += len(proof.slots)
            pages += len(proof.addresses)
            siblings += len(proof.siblings)
        assert state.a == 1 and state.ticks == steps <= profile.step_bound(len(raw))
        hashes.append(dict(bytes=len(raw), instructions=steps, opened_words=pages, hidden_subtrees=siblings))
    assert radix_order([maximum, 3, 1, 35, 0], 48) == (0,1,3,35,maximum)
    print(json.dumps(dict(dense_verified_chunks=chunks, invalid_openings_rejected=checks,
                          capacity_2_to_48_stored_nodes=huge_nodes,
                          sha256=hashes), sort_keys=True))


if __name__ == '__main__':
    main()
