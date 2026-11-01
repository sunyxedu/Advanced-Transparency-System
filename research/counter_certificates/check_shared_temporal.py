#!/usr/bin/env python3
"""Shared-seed tables in raw/Event historical commitments, without signatures."""
import argparse
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import random

import temporal_manifest_wire as w
import shared_seed_wire as s
import shared_temporal_wire as v
from shared_temporal_model import Archive,Auditor
from shared_seed_model import fixture,BuildFailure
from temporal_manifest_model import Chronicle,Manifest,path


HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def raw_record(profile,keys,payload=b''):
    keys = sorted(set(keys))
    width = (profile[0]+7)//8
    return len(keys).to_bytes(2,'big')+b''.join(key.to_bytes(width,'big') for key in keys)+len(payload).to_bytes(4,'big')+payload


def build(profile,records,cases):
    archive,auditor,packets = Archive(profile),Auditor(profile),[]
    for raw in records:
        mutable = bytearray(raw)
        packet,cp = archive.append(mutable)
        mutable[:] = b'\xff'*len(mutable)
        assert archive.raw_records[-1] == raw
        assert auditor.append(bytes(bytearray(raw)),packet,cp) == cp
        packets.append(packet)
        cases['independent_owned_raw_replays'] += 1
    count,radix,child,tables,rows = len(archive.events),1 << profile[1],1,0,0
    while child <= count:
        full,remainder = divmod(count,radix*child)
        partial = remainder//child
        tables += full*(2*radix-1)+partial
        rows += child*(full*radix*radix+partial*(partial+1)//2)
        child *= radix
    assert archive.table_count == auditor.accepted_tables == tables <= 3*count
    assert archive.row_visits == auditor.row_visits == rows
    assert not any(hasattr(auditor,name) for name in ('events','tables','manifests'))
    assert len(auditor.keys) == count and len(auditor.source.slots) <= count.bit_length()
    cases['complete_archive_cost_identities'] += 1
    return archive,packets,dict(raw_records=len(records),events=count,tables=tables,source_row_visits=rows,
                                coefficient_work=dict(archive.work))


def query(archive,count,key,cases,mutate=False):
    profile,cp = archive.profile,archive.checkpoints[count]
    head = next((event for event in reversed(archive.events[:cp[1]]) if event[1] == key),None)
    proof,history = archive.latest(count,key),archive.history(count,key)
    assert v.verify_latest(profile,cp,key,proof) == (True,head)
    assert v.verify_history(profile,cp,key,proof,history)
    raw_positions = [i for i,raw in enumerate(archive.raw_records[:count]) if key in w.project(profile,raw)[0]]
    assert [row[1] for row in history] == raw_positions
    starts = {0,count,count//2}
    if head is not None:starts.update((head[5],head[5]+1))
    for start in starts:
        assert v.verify_suffix_absence(profile,cp,key,start,proof) == (not any(i >= start for i in raw_positions))
        cases['raw_suffix_absence_predicates'] += 1
    assert not v.verify_suffix_absence(profile,cp,key,count+1,proof)
    assert not v.verify_suffix_absence(profile,cp,key,True,proof)
    cases['latest_queries'] += 1
    cases['history_queries'] += 1
    decoded = json.loads(proof)
    for piece in decoded[2]:
        kind = ('leaf_pieces' if piece[0] == 'leaf' else 'small_pieces' if piece[0] == 'small-table'
                else 'free_pieces' if piece[2][1] is None else 'owner_pieces')
        cases[kind] += 1
    if not mutate:
        return proof
    invalid = []
    def change(action):
        value = json.loads(proof)
        action(value)
        invalid.append(w.encode(value))
    change(lambda p:p.__setitem__(0,True))
    change(lambda p:p.append(None))
    change(lambda p:p[2].append(['leaf',[]]))
    if head is not None:
        change(lambda p:p[1][0].__setitem__(0,cp[1]))
        change(lambda p:p[1][0].__setitem__(5,cp[0]))
        change(lambda p:p[1][0].__setitem__(3,True))
        change(lambda p:p.__setitem__(3,p[3]+'00'))
    if decoded[2]:
        change(lambda p:p[2].pop())
    for i,piece in enumerate(decoded[2]):
        if piece[0] == 'leaf':
            change(lambda p,i=i:p[2][i][1][0].__setitem__(1,key))
        else:
            change(lambda p,i=i:p[2][i][1][0][0].__setitem__(0,cp[1]))
            change(lambda p,i=i:p[2][i][1][1][1].__setitem__(1,cp[1]+1))
            if piece[0] == 'small-table':
                change(lambda p,i=i:p[2][i][1][1][2][1].__setitem__(0,key))
                change(lambda p,i=i:p[2][i].append(None))
            else:
                change(lambda p,i=i:p[2][i][2][0][1][0].__setitem__(1,p[2][i][2][0][1][0][1]+1))
                if piece[2][1] is not None:
                    change(lambda p,i=i:p[2][i][2].__setitem__(1,None))
                    change(lambda p,i=i:p[2][i][2][1][0].__setitem__(1,key))
    invalid += [proof+b' ',proof[:-1],b'null',b'[]',b'\xff']
    for bad in invalid:
        assert not v.verify_latest(profile,cp,key,bad)[0]
    cases['rejected_query_mutations'] += len(invalid)
    other = profile[:]
    other[2] = 'b2'*32
    assert not v.verify_latest(other,cp,key,proof)[0]
    cases['rejected_context_replays'] += 1
    if history:
        altered = [row[:] for row in history]
        altered[0][2] += '00'
        invalid_history = [history[:-1],history+history[-1:],altered]
        if len(history) > 1:
            invalid_history.append(list(reversed(history)))
        for bad in invalid_history:
            assert not v.verify_history(profile,cp,key,proof,bad)
        cases['rejected_history_mutations'] += len(invalid_history)
    return proof


def sources(archive,cuts,cases):
    for count in cuts:
        cp = archive.checkpoints[count]
        for i in sorted({0,count//2,count-1}) if count else []:
            data,proof = archive.raw_records[i],archive.raw.inclusion(count,i)
            assert v.verify_raw_source(archive.profile,cp,i,data,proof)
            assert not v.verify_raw_source(archive.profile,cp,i,data+b'\0',proof)
            cases['raw_source_openings'] += 1
        for old in (n for n in cuts if n <= count):
            proof = archive.extension(old,count)
            assert v.verify_extension(archive.profile,archive.checkpoints[old],cp,proof)
            cases['paired_chronology_extensions'] += 1
            for column in (1,2):
                bad = json.loads(proof)
                if bad[column]:
                    bad[column][0] = '0'*64
                else:
                    bad[column].append('0'*64)
                assert not v.verify_extension(archive.profile,archive.checkpoints[old],cp,w.encode(bad))
                cases['rejected_extension_mutations'] += 1


def streams(cases):
    options = ((),(0,),(1,),(0,1),(1,2),(2,3))
    profile = [2,1,'a1'*32]
    for sequence in itertools.product(options,repeat=3):
        records = [raw_record(profile,keys,bytes([i])) for i,keys in enumerate(sequence)]
        archive,_,_ = build(profile,records,cases)
        for count in range(4):
            for key in range(4):
                query(archive,count,key,cases,count == 3 and key == 0)
            cases['original_checkpoints'] += 1
        sources(archive,list(range(4)),cases)
        cases['exhaustive_raw_streams'] += 1
    reports,rng = [],random.Random(0xB17A)
    for width,a,length in ((8,1,65),(8,2,129),(16,3,131),(128,3,257)):
        profile,universe = [width,a,'a1'*32],1 << width
        patterns = dict(hot=[(1,)]*length,random=[(rng.randrange(universe),) for _ in range(length)],
                        multiple=[tuple(sorted({rng.randrange(universe) for _ in range(1+i%3)})) for i in range(length)],
                        empty_interleaved=[() if i%3 else (0,1) for i in range(length)])
        for name,rows in patterns.items():
            records = [raw_record(profile,keys,bytes([i%256])*(i%11)) for i,keys in enumerate(rows)]
            archive,packets,report = build(profile,records,cases)
            keys = sorted({0,1,universe-1,*[key for row in rows[::max(1,length//8)] for key in row],
                           *[rng.randrange(universe) for _ in range(4)]})
            cuts = sorted({0,1,length//4,length//2,length-1,length})
            for count in cuts:
                for key in keys:
                    query(archive,count,key,cases,True)
                cases['original_checkpoints'] += 1
            sources(archive,cuts,cases)
            prefix,prefix_packets,_ = build(profile,records[:length//2],cases)
            assert prefix_packets == packets[:length//2] and prefix.current() == archive.checkpoints[length//2]
            for key in keys:
                assert prefix.latest(length//2,key) == archive.latest(length//2,key)
                cases['old_proof_bytes_after_later_appends'] += 1
            report.update(profile=profile[:2],pattern=name)
            reports.append(report)
    return reports


def poisoned_audit(profile,records,packets,checkpoints,bad_raw,bad_packet,bad_cp,cases):
    auditor = Auditor(profile)
    for i,raw in enumerate(records):
        auditor.append(raw,packets[i],checkpoints[i+1])
    try:
        auditor.append(bad_raw,bad_packet,bad_cp)
    except (ValueError,RuntimeError):
        pass
    else:
        raise AssertionError('invalid own-byte replay accepted')
    assert auditor.failed
    for action in (auditor.current,lambda:auditor.append(bad_raw,bad_packet,bad_cp)):
        try:
            action()
        except ValueError:
            cases['rejected_failed_auditor_actions'] += 1
        else:
            raise AssertionError('failed auditor continued')


def failures(cases):
    profile = [8,2,'a1'*32]
    records = [raw_record(profile,keys,b'x') for keys in ((1,2),(),(2,3),(4,5),(1,6))]
    archive,packets,_ = build(profile,records,cases)
    mutations = []
    for mode in ('missing','extra','coefficient','small_recipe','version','event_start','raw_position','syntax'):
        bad = json.loads(packets[-1])
        if mode == 'missing':bad[3].pop()
        elif mode == 'extra':bad[3].append(bad[3][0])
        elif mode == 'coefficient':
            recipe = next(recipe for recipe in bad[3] if len(recipe) > 1)
            recipe[1] = '00'*(len(recipe[1])//2)
        elif mode == 'small_recipe':
            index = next(i for i,recipe in enumerate(bad[3]) if recipe == [0])
            bad[3][index] = [False]
        elif mode == 'version':bad[0] = True
        elif mode == 'event_start':bad[2] += 1
        elif mode == 'raw_position':bad[1] += 1
        mutations.append((mode,w.encode(bad)+(b' ' if mode == 'syntax' else b''),records[-1],archive.current()))
    mutations.append(('owned_raw_bytes',packets[-1],raw_record(profile,(1,7),b'x'),archive.current()))
    bad_cp = archive.current()
    bad_cp[3] = '0'*64
    bad_cp = w.checkpoint(profile,*bad_cp[:4])
    mutations.append(('source_root',packets[-1],records[-1],bad_cp))
    for mode,packet,raw,cp in mutations:
        poisoned_audit(profile,records[:-1],packets[:-1],archive.checkpoints,raw,packet,cp,cases)
        cases['rejected_audit_'+mode] += 1
    for mode in ('missing','exception'):
        producer,_,_ = build(profile,records[:4],cases)
        before = producer.source.count
        saved = {(n,key):producer.latest(n,key) for n in range(5) for key in range(8)}
        def sampler(ref,phase,attempt,index,bits):
            if w.interval(profile,ref)[1] >= before+2:
                if mode == 'missing':return None
                raise RuntimeError('controlled callback failure')
            return fixture(profile,ref,phase,attempt,index,bits)
        pending = raw_record(profile,(7,8,9),b'pending')
        try:
            producer.append(pending,sampler)
        except BuildFailure as error:
            assert error.phase == ('coefficient' if mode == 'missing' else 'sampler_exception')
        else:
            raise AssertionError('controlled partial-record failure absent')
        assert producer.failed and producer.source.count == before+1 and producer.raw.count == 4
        if mode == 'exception':
            assert producer.work['coefficient_requests'] > producer.work['coefficient_draws']
        for (n,key),proof in saved.items():
            assert producer.latest(n,key) == proof and v.verify_latest(profile,producer.checkpoints[n],key,proof)[0]
            cases['old_proofs_after_failed_append'] += 1
        for action in (producer.current,lambda:producer.append(pending)):
            try:action()
            except ValueError:cases['rejected_failed_producer_actions'] += 1
            else:raise AssertionError('failed producer continued')
        cases['partial_multikey_failures'] += 1
    for phase,total,level in (('primary',8,3),('pool',8,3)):
        profile = [8,1,'a1'*32]
        records = [raw_record(profile,(key,),b'prefix') for key in range(total-1)]
        producer,_,_ = build(profile,records,cases)
        saved = {(n,key):producer.latest(n,key) for n in range(total) for key in range(total+1)}
        target,seen = [level,0,'P',2],[]
        def cap_sampler(ref,kind,attempt,index,bits):
            seen.append((ref,kind))
            if kind == 'primary':return 1 if phase == 'primary' else 41
            return 1 if phase == 'pool' and ref == target else 65
        producer.max_primary = 1
        producer.max_pools = 1
        pending = raw_record(profile,(total-1,),b'pending')
        try:
            producer.append(pending,cap_sampler)
        except BuildFailure as error:
            assert error.phase == ('primary_limit' if phase == 'primary' else 'pool_limit')
        else:
            raise AssertionError('real retry-cap failure did not occur')
        assert any(ref == target for ref,_ in seen)
        assert producer.failed and producer.source.count == total-1 and producer.raw.count == total-1
        assert producer.work['rejected_primary_profiles' if phase == 'primary' else 'rejected_pool_limits'] > 0
        for (n,key),proof in saved.items():
            assert producer.latest(n,key) == proof and v.verify_latest(profile,producer.checkpoints[n],key,proof)[0]
            cases['old_proofs_after_real_cap_failure'] += 1
        for action in (producer.current,lambda:producer.append(pending)):
            try:action()
            except ValueError:cases['rejected_failed_producer_actions'] += 1
            else:raise AssertionError('cap-failed producer continued')
        cases['real_'+phase+'_cap_failures'] += 1


def unaudited_control(cases):
    profile = [8,1,'a1'*32]
    records = [raw_record(profile,(1,),b'x'),raw_record(profile,(1,),b'y')]
    archive,packets,_ = build(profile,records,cases)
    honest = archive.manifests[2]
    descriptors = json.loads(w.encode(honest.descriptors))
    assert descriptors[0][2] == [v.SMALL_TAG,[1]]
    descriptors[0][2] = [v.SMALL_TAG,[2]]
    manifest = Manifest(profile,2,descriptors)
    source = Chronicle(lambda l,r:w.digest('source-node',profile,l,r),w.digest('source-empty',profile))
    source.append(w.digest('source-leaf',profile,archive.events[0],archive.manifests[1].root))
    source.append(w.digest('source-leaf',profile,archive.events[1],manifest.root))
    cp = w.checkpoint(profile,2,2,archive.raw.roots[2],source.roots[2])
    birth = [archive.events[1],manifest.root,source.inclusion(2,1)]
    piece = ['small-table',[birth,descriptors[0],path(manifest.tree,0)]]
    forged = w.encode([v.VERSION,None,[piece],None])
    assert v.verify_latest(profile,cp,1,forged) == (True,None)
    assert not v.verify_latest(profile,archive.current(),1,forged)[0]
    poisoned_audit(profile,records[:1],packets[:1],archive.checkpoints,records[1],packets[1],cp,cases)
    cases['unaudited_root_acceptance_controls'] += 1
    cases['unaudited_root_rejected_by_replay'] += 1
    # Two separately consistent trees alone allow a fabricated Event advance
    # at an unchanged raw count. The coupled protocol explicitly forbids it.
    old = archive.checkpoints[1]
    mismatch = w.checkpoint(profile,old[0],archive.current()[1],old[2],archive.current()[3])
    proof = w.encode([1,[],archive.source.consistency(old[1],mismatch[1])])
    assert w.verify_extension(profile,old,mismatch,proof)
    assert not v.verify_extension(profile,old,mismatch,proof)
    cases['rejected_unchanged_raw_changed_event_extension'] += 1


def outside_owner(cases):
    profile = [16,2,'a1'*32]
    for latest in range(7,70,5):
        keys = [0]+list(range(1,80))
        keys[latest] = 0
        records = [raw_record(profile,(key,),bytes([i])) for i,key in enumerate(keys)]
        archive,_,_ = build(profile,records,cases)
        cp,references = archive.current(),w.cover(profile,1,len(keys))
        target = next((ref for ref in references if ref[0] and w.interval(profile,ref)[0] <= latest < w.interval(profile,ref)[1]),None)
        if target is None:continue
        manifest,offset,interval = archive.table_for(target)
        core = interval.core
        for position,owner in enumerate(keys):
            if interval.begin <= position < interval.end or owner == 0 or core.evaluate(owner) != core.evaluate(0):continue
            assert s.verify_same_occupied_slot(profile,core.descriptor,0,owner,core.proof(0))
            table_open = [archive.source_open(cp,manifest.end-1),manifest.descriptors[offset],path(manifest.tree,offset)]
            bad_piece = ['shared-table',table_open,[w.decode(core.proof(0)),archive.source_open(cp,position)]]
            assert w.checked_source(profile,cp,bad_piece[2][1]) == archive.events[position]
            pieces = [bad_piece if ref == target else archive.exclude(cp,0,ref) for ref in references]
            forged = w.encode([v.VERSION,archive.source_open(cp,0),pieces,archive.raw_records[0].hex()])
            assert not v.verify_latest(profile,cp,0,forged)[0]
            cases['rejected_genuine_owner_outside_interval'] += 1
            return dict(latest=latest,claimed=0,owner=position,interval=[interval.begin,interval.end])
    raise AssertionError('outside-interval collision fixture missing')


def small_descriptors(cases):
    from shared_temporal_model import replay_table
    profile = [8,2,'a1'*32]
    for count in range(1,5):
        keys = list(range(count))
        descriptor = [v.SMALL_TAG,keys]
        assert v.checked_table(profile,descriptor) == count
        assert replay_table(profile,keys+keys[::-1],[0]) == descriptor
        for recipe in ([False],[0,keys],[],[1],[0.0]):
            try:replay_table(profile,keys,recipe)
            except ValueError:cases['rejected_small_recipe_forms'] += 1
            else:raise AssertionError('bad exact-small recipe accepted')
        cases['exact_small_boundary_replays'] += 1
    for keys in ([],[False],[0,0],[1,0],[0,1,2,3,4],[-1],[256],[0.0]):
        try:v.checked_table(profile,[v.SMALL_TAG,keys])
        except ValueError:cases['rejected_small_descriptors'] += 1
        else:raise AssertionError('bad exact-small descriptor accepted')
    try:replay_table(profile,list(range(5)),[0])
    except ValueError:cases['rejected_small_recipe_above_limit'] += 1
    else:raise AssertionError('five-key small recipe accepted')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence',type=Path,default=HERE/'shared-temporal-evidence.json')
    args = parser.parse_args()
    names = ('check_shared_temporal.py','shared_temporal_model.py','shared_temporal_wire.py','shared_seed_model.py',
             'shared_seed_wire.py','temporal_manifest_model.py','temporal_manifest_wire.py')
    fingerprints = {str((HERE/name).relative_to(REPO)):hashlib.sha256((HERE/name).read_bytes()).hexdigest() for name in names}
    result = dict(kind='shared-seed-temporal-owned-raw-replay-and-detached-proof-screen',passed=False,
                  sources_sha256=fingerprints,
                  scope='Raw and Event histories, actual birth manifests, shared-seed layouts, independent own-byte replay, original-checkpoint latest/absence/history/source/extension proofs and failure/adversarial controls',
                  limits='Diagnostic multikey raw encoding; no signatures/certification implementation, native constant-time selection or directory, allocation/timing benchmark, RNG validation, quantum security level or SOTA claim.')
    cases = Counter()
    try:
        result['patterns'] = streams(cases)
        failures(cases)
        small_descriptors(cases)
        unaudited_control(cases)
        result['outside_owner_control'] = outside_owner(cases)
        for required in ('leaf_pieces','small_pieces','free_pieces','owner_pieces','partial_multikey_failures',
                         'unaudited_root_rejected_by_replay','rejected_genuine_owner_outside_interval'):
            assert cases[required] > 0
        for name,expected in fingerprints.items():assert hashlib.sha256((REPO/name).read_bytes()).hexdigest() == expected
        result['passed'] = True
    except BaseException as error:
        result['failure'] = dict(type=type(error).__name__,message=str(error))
        raise
    finally:
        result['cases'] = dict(sorted(cases.items()))
        args.evidence.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(dict(passed=True,cases=result['cases'],control=result['outside_owner_control'],evidence=str(args.evidence))))


if __name__ == '__main__':
    main()
