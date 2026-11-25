"""Threshold cosigning after independent raw and index replay, including a durable same-origin fork check."""

from hashlib import sha256
from contextlib import closing
import sqlite3

from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from incidence_directory import Pin
from packed_digit_runs import require
from rank_page_batches import Ed25519,MLDSA44
from rfc_catalog_query import verify_inclusion
from vindex_history import verify_raw_records


SUITES = {b'Ed25519':Ed25519,b'ML-DSA-44':MLDSA44}


def context(trust):
    suite,origin,policy,layout,operator,roster = trust
    require(suite in SUITES and len(roster) == 4 and len(set([operator,*roster])) == 5 and
            all(type(k) is bytes and len(k) == SUITES[suite].key_bytes for k in [operator,*roster]) and
            type(policy) is bytes and len(policy) == 32 and layout in ('frequency','adaptive-1'),
            'invalid enrolled origin, projection or roster')
    return sha256(encode([b'IncWctx1',*trust])).digest()


def initial(ctx):
    return sha256(b'IncWgen1'+ctx).digest()


def entry(ctx,e,t,raw,fields):
    return encode([b'IncWrow1',ctx,e,t,raw,fields])


def statement(ctx,previous,e,t,raw,history):
    return encode([b'IncWsig1',ctx,previous,e,t,raw,history])


def receipt_hash(msg):
    return sha256(b'IncWnext'+msg).digest()


def attest(scheme,public,secret,db,ctx,expected,msg,signature):
    """expected is derived by this witness from its own checked raw stream and approved program."""
    require(scheme.verify(public,msg,signature) and msg == expected,'operator and independent witness replay differ')
    tag,c,prior,e,t,raw,history = decode(msg)
    require(tag == b'IncWsig1' and c == ctx and type(e) is int and type(t) is int and
            0 < e <= t < 1 << 63 and all(type(s) is bytes and len(s)==32 for s in (raw,history,prior)),
            'invalid signed checkpoint')
    with closing(sqlite3.connect(db,isolation_level=None)) as con:
        con.execute('CREATE TABLE IF NOT EXISTS votes (e INTEGER PRIMARY KEY, t INTEGER, msg BLOB, vote BLOB)')
        con.execute('BEGIN IMMEDIATE')
        old = con.execute('SELECT msg,vote FROM votes WHERE e=?',(e,)).fetchone()
        if old is not None:
            require(old[0] == msg,'conflicting statement at an already signed date')
            con.commit()
            return old[1]
        previous = con.execute('SELECT e,t,msg FROM votes ORDER BY e DESC LIMIT 1').fetchone()
        allowed = (e == 1 and prior == initial(ctx)) if previous is None else (
            e == previous[0]+1 and t > previous[1] and prior == receipt_hash(previous[2]))
        require(allowed,'witness has not checked the proposed immediate predecessor')
        vote = scheme.sign(secret,b'IncVote1'+msg)
        con.execute('INSERT INTO votes VALUES (?,?,?,?)',(e,t,msg,vote))
        con.commit()
        return vote


def verify_head(trust,cert):
    ctx = context(trust)
    suite,_,_,_,pub,peers = trust
    msg,signature,votes = cert
    tag,c,previous_hash,e,t,raw,hist = decode(msg)
    require(tag == b'IncWsig1' and c == ctx and type(e) is int and type(t) is int and
            0 < e <= t < 1 << 63 and all(type(s) is bytes and len(s)==32 for s in (raw,hist,previous_hash)),
            'wrong cosigned context')
    scheme = SUITES[suite]()
    require(scheme.verify(pub,msg,signature) and type(votes) is list and 3 <= len(votes) <= 4,
            'invalid origin signature or insufficient votes')
    previous = -1
    for i,s in votes:
        require(type(i) is int and previous < i < 4 and scheme.verify(peers[i],b'IncVote1'+msg,s),
                'invalid, duplicated or unrelated witness vote')
        previous = i
    return ctx,e,t,raw,hist


def read(trust,request,packet):
    from adaptive_incidence import read as mixed_read
    from incidence_query import read as bank_read
    cert,fields,path,wire,bodies,sides = packet
    ctx,latest,end,_,hist = verify_head(trust,cert)
    e,t,raw,key,lo,hi,last,raw_proof = request
    require(type(e) is int and 1 <= e <= latest and type(t) is int and 0 < t <= end and type(raw_proof) is bool,
            'invalid requested issuance')
    pin = Pin(*fields)
    verify_inclusion(latest,e-1,TreeHash.leaf(entry(ctx,e,t,raw,fields)),hist,tuple(path))
    if trust[3] == 'frequency':
        result = bank_read(pin,'frequency',t,key,lo,hi,wire,bodies,latest=last)
    else:
        result = mixed_read(pin,t,key,lo,hi,wire,bodies,latest=last)
    if result and raw_proof:
        require(type(sides) is bytes and len(sides)%32 == 0,'malformed original raw path')
        verify_raw_records(t,raw,tuple(p for p,_ in result),tuple(bodies),tuple(sides[i:i+32] for i in range(0,len(sides),32)))
    else:
        require(not sides,'unneeded original raw opening')
    return result
