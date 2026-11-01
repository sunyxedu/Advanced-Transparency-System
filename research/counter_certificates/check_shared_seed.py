#!/usr/bin/env python3
"""Shared universal coefficients, capped unary layouts and detached evaluation.

This is a representation/relation check, not a transparency protocol or timing
experiment. Expected-time conclusions require the stated fresh-uniform-word
model; reproducible coefficient fixtures do not prove that probability model.
"""
import argparse
from collections import Counter
from fractions import Fraction
import hashlib
import itertools
import json
from pathlib import Path
import random

import shared_seed_wire as s
import temporal_manifest_wire as w
from shared_seed_model import Table, BuildFailure, replay
from temporal_manifest_model import births


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def changed_hash(value):
    return ('1' if value[0] == '0' else '0')+value[1:]


def universal(cases):
    for bits in range(2, 8):
        domain, multipliers = range(1 << bits), range(1, 1 << bits, 2)
        for output in range(bits+1):
            values = [[s.multiply_shift(key, a, bits, output) for a in multipliers] for key in domain]
            for x, y in itertools.combinations(domain, 2):
                collisions = sum(left == right for left, right in zip(values[x], values[y]))
                assert collisions*(1 << output) <= 2*len(multipliers)
                cases['complete_toy_universal_pair_bounds'] += 1


def mutations(profile, table, key, proof, cases):
    decoded, invalid = json.loads(proof), []

    def change(action):
        value = json.loads(proof)
        action(value)
        invalid.append(w.encode(value))

    change(lambda p: p.__setitem__(0, True))
    change(lambda p: p.append(None))
    change(lambda p: p[1].pop())
    change(lambda p: p[1][0].__setitem__(0, p[1][0][0]+1))
    change(lambda p: p[1][0].__setitem__(1, p[1][0][1]+1))
    change(lambda p: p[1][0].__setitem__(2, changed_hash(p[1][0][2])))
    if decoded[2] is not None:
        change(lambda p: p[2][0].__setitem__(0, p[2][0][0]+1))
        change(lambda p: p[2][0].__setitem__(1, p[2][0][1]+1))
        change(lambda p: p[2].__setitem__(2, '00'*(len(p[2][2])//2)))
        change(lambda p: p[2][3].append('0'*64))
    if decoded[3] is not None:
        change(lambda p: p[3].__setitem__(0, p[3][0]+1))
        change(lambda p: p[3].__setitem__(2, changed_hash(p[3][2])))
    invalid += [proof+b' ', proof[:-1], b'null', b'[]', b'\xff']
    for bad in invalid:
        assert not s.verify_evaluation(profile,table.descriptor,key,bad)[0]
    cases['rejected_evaluation_mutations'] += len(invalid)
    other = profile[:]
    other[2] = changed_hash(other[2])
    assert not s.verify_evaluation(other,table.descriptor,key,proof)[0]
    cases['rejected_context_replays'] += 1


def check_table(profile, rows, queries, cases, nonce=0, mutate=False):
    copied = list(rows)
    table = Table(profile,copied,nonce=nonce)
    copied[:] = [None]*len(copied)
    assert replay(profile,list(rows),table.recipe()) == table.descriptor
    assert not any(name in vars(table) for name in ('rows','keys','groups','offsets','positions','permutation','places'))
    fields = table.fields()
    d = table.distinct
    assert sum(row['logical_bits'] for row in fields['bit_arrays'].values()) <= 66*d+1
    assert fields['representatives'] <= 4*len(rows)+1
    assert fields['inverse'] <= 3*d
    assert fields['pool_count'] <= fields['pool_limit'] == 4+s.ceil_log(d)
    members = set(rows)
    slots = [table.evaluate(key) for key in members]
    assert all(occupied for _,occupied in slots) and len({slot for slot,_ in slots}) == d
    cases['accepted_layouts_and_owned_replays'] += 1
    for key in queries:
        proof, result = table.proof(key), table.evaluate(key)
        assert s.verify_evaluation(profile,table.descriptor,key,proof) == (True,result)
        slot,occupied = result
        cases['detached_evaluations'] += 1
        cases['empty_bucket_evaluations' if slot is None else ('occupied_evaluations' if occupied else 'free_slot_evaluations')] += 1
        if occupied:
            position,calls = table.owner(slot,lambda i:rows[i])
            assert 0 <= position < len(rows) and calls <= d.bit_length()
            assert table.evaluate(rows[position]) == result
            if key in members:
                assert rows[position] == key
                assert not s.verify_same_occupied_slot(profile,table.descriptor,key,rows[position],proof)
            else:
                assert rows[position] != key
                assert s.verify_same_occupied_slot(profile,table.descriptor,key,rows[position],proof)
                cases['genuine_owner_relations'] += 1
            cases['encoded_owner_inverse_checks'] += 1
        if mutate:
            mutations(profile,table,key,proof,cases)
    return table,fields


def exhaustive(cases):
    profile = [2,1,'a1'*32]
    for length in range(1,6):
        for rows in itertools.product(range(4),repeat=length):
            check_table(profile,rows,range(4),cases,mutate=length <= 2)
            cases['exhaustive_streams'] += 1
    profile = [3,1,'a1'*32]
    for mask in range(1,256):
        rows = [key for key in range(8) if mask >> key & 1]
        check_table(profile,rows,range(8),cases,nonce=mask,mutate=False)
        cases['exhaustive_subsets'] += 1


def patterns(cases):
    rng, reports = random.Random(0xF151), []
    for width,length in ((8,129),(16,257),(128,1025),(256,1025)):
        profile, universe = [width,1,'a1'*32], 1 << width
        samples = dict(hot=[1]*length,
                       fresh=[i for i in range(length)],
                       random=[rng.randrange(universe) for _ in range(length)],
                       mixed=[i if i%3 == 0 else i%11 for i in range(length)])
        for name,rows in samples.items():
            queries = sorted({0,1,universe-1,*rows[::max(1,length//16)],*[rng.randrange(universe) for _ in range(16)]})
            table,fields = check_table(profile,rows,queries,cases,nonce=name,mutate=True)
            reports.append(dict(width=width,pattern=name,rows=length,distinct=table.distinct,
                                fields=fields,counters=table.counters))
    assert max(row['fields']['pool_count'] for row in reports) > 1
    assert max(row['fields']['bit_arrays']['capacity']['block_payload_bits'] for row in reports) > 256
    return reports


def expect_replay_rejection(profile, rows, recipe, cases):
    try:
        replay(profile,rows,recipe)
    except (ValueError,TypeError,IndexError,OverflowError):
        cases['rejected_audit_recipes'] += 1
    else:
        raise AssertionError('malformed or noninjective recipe accepted')


def audit_controls(cases):
    profile,rows = [8,1,'a1'*32],[0,1,2,3]
    sampler = lambda phase,attempt,index,bits:1 if phase == 'primary' else 65
    table = Table(profile,rows,sampler)
    assert len(table.pool.values) == 1
    recipe = table.recipe()
    edits = [lambda p:p.__setitem__(0,True),lambda p:p.__setitem__(1,'00'),
             lambda p:p[2].clear(),lambda p:p[2].append('01'),lambda p:p[2].__setitem__(0,'01'),
             lambda p:p[3].__setitem__(0,True),lambda p:p[3].__setitem__(1,p[3][1]+'00'),
             lambda p:p[3].__setitem__(1,'00')]
    for edit in edits:
        bad = json.loads(w.encode(recipe))
        edit(bad)
        expect_replay_rejection(profile,rows,bad,cases)
    # Replaying checks the chosen injection, not that its coefficient was the
    # first successful random attempt. This bounded alternative is valid.
    alternative = [1,recipe[1],[recipe[2][0],recipe[2][0]],[5,'1e']]
    assert replay(profile,rows,alternative) != table.descriptor
    cases['accepted_nonminimal_bounded_recipe_controls'] += 1
    # A table alone is not a commitment to its source set: a singleton's
    # constant evaluator is valid for different singleton sources. The outer
    # source commitment and genuine-owner check remain necessary.
    single = Table(profile,[0],lambda phase,attempt,index,bits:1)
    assert replay(profile,[7],single.recipe()) == single.descriptor
    cases['function_only_not_source_binding_controls'] += 1


def failure_controls(cases):
    profile = [8,1,'a1'*32]
    old = Table(profile,[1,4,7])
    saved = [old.proof(key) for key in range(16)]
    trials = [('primary_limit',range(8),lambda *args:1),
              ('pool_limit',range(4),lambda *args:1),
              ('coefficient',range(4),lambda *args:None),
              ('coefficient',range(4),lambda *args:2)]
    for expected,rows,sampler in trials:
        try:
            Table(profile,rows,sampler,max_primary=1,max_pools=1)
        except BuildFailure as error:
            assert error.phase == expected
            cases['rejected_build_'+expected] += 1
        else:
            raise AssertionError('controlled failing sampler succeeded')
    def broken_sampler(*args):
        raise RuntimeError('controlled sampler callback failure')
    try:
        Table(profile,range(4),broken_sampler)
    except BuildFailure as error:
        assert error.phase == 'sampler_exception' and error.counters['coefficient_requests'] == 1
        cases['rejected_build_sampler_exception'] += 1
    else:
        raise AssertionError('broken sampler callback succeeded')
    def primary_retry(phase,attempt,index,bits):
        return (1 if attempt == 0 else 41) if phase == 'primary' else 65
    recovered = Table(profile,range(8),primary_retry,max_primary=2,max_pools=1)
    assert recovered.counters['primary_trials'] == 2
    assert replay(profile,range(8),recovered.recipe()) == recovered.descriptor
    cases['recovered_primary_cap_rejections'] += 1
    sampler = lambda phase,attempt,index,bits:1 if phase == 'primary' or attempt == 0 else 65
    recovered = Table(profile,range(4),sampler,max_primary=1,max_pools=2)
    assert recovered.counters['rejected_pool_limits'] == 1 and recovered.pool.values == [65]
    assert replay(profile,range(4),recovered.recipe()) == recovered.descriptor
    cases['recovered_exhausted_pool_rejections'] += 1
    # At B=4096, 2048 pairs each failing 15 times exhaust the global unary
    # budget even though all buckets finally become injective at attempt 16.
    profile = [32,1,'a1'*32]
    rows = [key for i in range(2048) for key in (i << 20,(i << 20)+1)]
    sampler = lambda phase,attempt,index,bits:1 if phase == 'primary' or index < 15 else (1 << 31)+1
    try:
        Table(profile,rows,sampler,max_primary=1,max_pools=1)
    except BuildFailure as error:
        assert error.phase == 'pool_limit' and error.counters.get('rejected_unary_caps') == 1
        assert not error.counters.get('rejected_pool_limits',0)
        cases['rejected_complete_but_oversized_unary_pool'] += 1
    else:
        raise AssertionError('oversized completed unary layout accepted')
    sampler = lambda phase,attempt,index,bits:1 if phase == 'primary' or (attempt == 0 and index < 15) else (1 << 31)+1
    recovered = Table(profile,rows,sampler,max_primary=1,max_pools=2)
    assert recovered.counters['rejected_unary_caps'] == 1 and len(recovered.pool.values) == 1
    assert recovered.selectors.length == 4096
    assert replay(profile,rows,recovered.recipe()) == recovered.descriptor
    for key in (0,1,2,17,1 << 31,(1 << 32)-1):
        assert s.verify_evaluation(profile,recovered.descriptor,key,recovered.proof(key)) == (True,recovered.evaluate(key))
    cases['recovered_unary_cap_rejections'] += 1
    assert [old.proof(key) for key in range(16)] == saved
    cases['old_object_proofs_after_failed_constructions'] += len(saved)


def archive_budget(cases):
    for a in range(1,7):
        profile,radix,total = [128,a,'a1'*32],1 << a,0
        for end in range(1,1026):
            for ref in births(profile,end):
                begin,stop = w.interval(profile,ref)
                total += 4+s.ceil_log(stop-begin)
            exact,child = 0,1
            while child <= end:
                parents,remainder = divmod(end,radix*child)
                partial = remainder//child
                local = lambda r:4+s.ceil_log(r*child)
                exact += parents*(local(radix)+2*sum(local(r) for r in range(1,radix)))
                exact += sum(local(r) for r in range(1,partial+1))
                child *= radix
            envelope = 2*end*(Fraction(a,1-Fraction(1,radix)) / (1-Fraction(1,radix))
                              + Fraction(4,1-Fraction(1,radix)))
            assert exact == total <= envelope
            cases['all_history_coefficient_pool_identities'] += 1
    for distinct in range(1,4097):
        buckets = 1 << s.ceil_log(distinct)
        limit = 4+s.ceil_log(buckets)
        assert Fraction(buckets,1 << limit)+Fraction(2*buckets,8*buckets) == Fraction(5,16)
        assert distinct+Fraction(2*distinct*(distinct-1),buckets) <= 3*distinct
        cases['finite_primary_and_pool_bound_checks'] += 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence',type=Path,default=HERE/'shared-seed-evidence.json')
    args = parser.parse_args()
    names = ('check_shared_seed.py','shared_seed_model.py','shared_seed_wire.py',
             'temporal_manifest_model.py','temporal_manifest_wire.py')
    fingerprints = {str((HERE/name).relative_to(REPO)):hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in names}
    result = dict(kind='shared-seed-capped-unary-perfect-function-relation-screen',passed=False,
                  sources_sha256=fingerprints,
                  scope='Actual packed capacity/selector/occupancy fields, block-rank Merkle proofs, coefficient-pool openings, own-key replay, encoded representative inversion, complete toy universal bounds, all-history coefficient budgets and controlled cap failures',
                  limits='Not integrated with raw records, birth manifests, original checkpoints or signatures. No native constant-time select or byte allocation, quantum security level, RNG validation, timing or SOTA claim. A function descriptor alone does not bind a source set.')
    cases = Counter()
    try:
        universal(cases)
        exhaustive(cases)
        result['patterns'] = patterns(cases)
        audit_controls(cases)
        failure_controls(cases)
        archive_budget(cases)
        for key in ('genuine_owner_relations','empty_bucket_evaluations','free_slot_evaluations',
                    'rejected_complete_but_oversized_unary_pool'):
            assert cases[key] > 0
        for name,expected in fingerprints.items():
            assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=result['cases'],evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
