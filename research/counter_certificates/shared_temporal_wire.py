"""Detached original-checkpoint queries with shared-seed temporal tables.

Checkpoints must already be authenticated under a semantic-replay policy.
This module checks no signatures and reads no producer/auditor state.
"""
import shared_seed_wire as s
import temporal_manifest_wire as w

VERSION = 3
SMALL_TAG = 'temporal-exact-small-v1'
SMALL_LIMIT = 4


def checked_table(profile, descriptor):
    w.require(type(descriptor) is list and bool(descriptor))
    if descriptor[0] == SMALL_TAG:
        w.shape(descriptor,2)
        width,_,_ = w.parameters(profile)
        keys = descriptor[1]
        w.require(type(keys) is list and 1 <= len(keys) <= SMALL_LIMIT)
        w.require(all(w.natural(key,(1 << width)-1) for key in keys))
        w.require(all(left < right for left,right in zip(keys,keys[1:])))
        return len(keys)
    s.checked_descriptor(profile,descriptor)
    w.require(descriptor[1] > SMALL_LIMIT)
    return descriptor[1]


def checked_manifest(profile, cp, ref, proof):
    w.shape(proof, 3)
    source, descriptor, path = proof
    birth = w.checked_source(profile, cp, source)
    begin, end = w.interval(profile, ref)
    w.require(ref[0] > 0 and birth[0] == end-1)
    w.shape(descriptor, 3)
    w.require(descriptor[0] == ref and descriptor[1] == [begin,end])
    w.interval(profile, descriptor[0])
    w.shape(descriptor[1], 2)
    w.require(all(w.natural(x) for x in descriptor[1]))
    w.require(checked_table(profile,descriptor[2]) <= end-begin)
    _, _, radix = w.parameters(profile)
    count = radix*w.valuation(radix,end)+1
    offset = (ref[0]-1)*radix+(ref[3] if ref[2] == 'Q' else 0)
    w.require(offset < count and type(path) is list and len(path) == (count-1).bit_length())
    node = w.digest('manifest-entry',profile,end,count,offset,descriptor)
    at = offset
    for sibling in path:
        w.require(w.is_hash(sibling))
        node = (w.digest('manifest-node',profile,sibling,node) if at & 1 else
                w.digest('manifest-node',profile,node,sibling))
        at //= 2
    w.require(at == 0 and w.digest('manifest-root',profile,end,count,node) == source[1])
    return descriptor[2]


def checked_exclusion(profile, cp, key, ref, proof):
    begin, end = w.interval(profile,ref)
    w.require(end <= cp[1])
    if ref[0] == 0:
        w.shape(proof,2)
        w.require(proof[0] == 'leaf')
        source = w.checked_source(profile,cp,proof[1])
        w.require(source[0] == begin and source[1] != key)
        return
    w.require(type(proof) is list and len(proof) in (2,3))
    descriptor = checked_manifest(profile,cp,ref,proof[1])
    if descriptor[0] == SMALL_TAG:
        w.shape(proof,2)
        w.require(proof[0] == 'small-table' and key not in descriptor[1])
        return
    w.shape(proof,3)
    w.require(proof[0] == 'shared-table')
    w.shape(proof[2],2)
    evaluation, owner_proof = proof[2]
    slot,occupied,context = s.checked_evaluation(profile,descriptor,key,evaluation)
    if not occupied:
        w.require(owner_proof is None)
        return
    owner = w.checked_source(profile,cp,owner_proof)
    w.require(begin <= owner[0] < end and owner[1] != key)
    buckets,bits,primary = s.checked_descriptor(profile,descriptor)
    bucket,base,capacity,secondary = context
    w.require(s.multiply_shift(owner[1],primary,bits,s.ceil_log(buckets)) == bucket)
    local = 0 if capacity == 1 else s.multiply_shift(owner[1],secondary,bits,s.ceil_log(capacity))
    w.require(base+local == slot)


def verify_latest(profile, cp, key, data):
    try:
        _,count = w.checked_checkpoint(profile,cp)
        width,_,_ = w.parameters(profile)
        w.require(w.natural(key,(1 << width)-1))
        proof = w.decode(data)
        w.shape(proof,4)
        version,positive,exclusions,record = proof
        w.require(type(version) is int and version == VERSION and type(exclusions) is list)
        if positive is None:
            w.require(record is None)
            answer,start = None,0
        else:
            answer = w.checked_source(profile,cp,positive)
            keys,record_hash = w.project(profile,w.record_from_hex(record))
            w.require(answer[1] == key and key in keys and record_hash == answer[2])
            start = answer[0]+1
        references = w.cover(profile,start,count)
        w.require(len(references) == len(exclusions))
        for ref,piece in zip(references,exclusions):
            checked_exclusion(profile,cp,key,ref,piece)
        return True,answer
    except (ValueError,TypeError,IndexError,OverflowError,RecursionError):
        return False,None


def verify_history(profile, cp, key, data, records):
    accepted,head = verify_latest(profile,cp,key,data)
    if not accepted or type(records) is not list:
        return False
    if head is None:
        return not records
    try:
        w.require(len(records) == head[3])
        previous,previous_raw,chain = -1,-1,w.chain_empty(profile,key)
        for count,record in enumerate(records,1):
            w.shape(record,3)
            position,raw_position,raw_hex = record
            w.require(w.natural(position) and previous < position < cp[1] and
                      w.natural(raw_position) and previous_raw < raw_position < cp[0])
            keys,value = w.project(profile,w.record_from_hex(raw_hex))
            w.require(key in keys)
            chain = w.chain_next(profile,key,chain,position,raw_position,value,count)
            previous,previous_raw = position,raw_position
        return previous == head[0] and previous_raw == head[5] and value == head[2] and chain == head[4]
    except (ValueError,TypeError,IndexError,OverflowError,RecursionError):
        return False


def verify_suffix_absence(profile, cp, key, raw_start, data):
    accepted,head = verify_latest(profile,cp,key,data)
    return (accepted and w.natural(raw_start,cp[0]) and
            (head is None or head[5] < raw_start))


def verify_extension(profile, old, new, data):
    try:
        old_raw,_ = w.checked_checkpoint(profile,old)
        new_raw,_ = w.checked_checkpoint(profile,new)
        return (old_raw != new_raw or old == new) and w.verify_extension(profile,old,new,data)
    except (ValueError,TypeError,IndexError,OverflowError,RecursionError):
        return False


verify_raw_source = w.verify_raw_source
