"""Cold stock VIndex evidence, with original operator signatures and shared historical raw proofs."""

from base64 import b64decode, b64encode
from bisect import bisect_left, bisect_right
from functools import cache
from hashlib import sha256
import json
from subprocess import run

from check_ct_certified_service import policy
from ct_cold_disclosure import TreeHash
from ct_public_prefix import LOGS
from external_prefix_caps import encode
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import verify_consistency
from shared_window_genesis_head import pack_head, public_roots
from vindex_cold_public import deployed_answers, deployed_joint_answers
from vindex_history import Page
from vindex_numeric_windows import elementary


def b64(x):
    return b64encode(x).decode('ascii')


def unpack(x):
    return b64decode(x, validate=True)


def raw_signature(case, data):
    head = data['SignedHead']
    if case == 'go':
        return [unpack(head), [[unpack(v) for v in data['ToHead']]]]
    paths=('ToHead',) if head['tree_size']==LOGS[case].size else ('ToPinned','AfterPinned')
    return [pack_head(case, head), [[unpack(v) for v in data[k]] for k in paths]]


def authenticate_raw(case, end, root, fields, go_verifier):
    head, paths = fields
    size, external = public_roots('sum.golang.org' if case == 'go' else case, head, go_verifier)
    stops = sorted(external)
    require(stops[-1] == size and end <= stops[0] and len(paths) == len(stops), 'different original signed scope')
    start = end
    for until, p in zip(stops, paths, strict=True):
        verify_consistency(start, until, root, external[until], tuple(p))
        start, root = until, external[until]
    return size


def raw_frontier(end, dates, positions, records, read_hidden):
    """Reconstruct each prefix and the union of original raw membership proofs in one RFC tree."""
    require(end > 0 and len(positions) == len(records) and list(positions) == sorted(set(positions)), 'invalid raw disclosures')
    require(not positions or 0 <= positions[0] <= positions[-1] < end, 'raw ordinal outside original prefix')
    dates = sorted(set(dates) | {end})
    require(0 <= dates[0] <= dates[-1] == end, 'out-of-scope raw pin')
    cells = {}

    def descend(a, n, i, j):
        z = a+n
        if i == j and bisect_right(dates, a) == bisect_left(dates, z):
            value = read_hidden(a, n)
        elif n == 1:
            require(i+1 == j and positions[i] == a, 'wrong original raw payload')
            value = TreeHash.leaf(records[i])
        else:
            l = split_size(n)
            m = bisect_left(positions, a+l, i, j)
            value = TreeHash.join(descend(a, l, i, m), descend(a+l, n-l, m, j))
        require(type(value) is bytes and len(value) == 32, 'invalid raw hash word')
        cells[a,n] = value
        return value

    descend(0, end, 0, len(positions))

    @cache
    def root(a,n):
        if not n:
            return sha256(b'').digest()
        if (a,n) in cells:
            return cells[a,n]
        require(n > 1, 'unavailable original subtree')
        l = split_size(n)
        return TreeHash.join(root(a,l),root(a+l,n-l))

    return {t:root(0,t) for t in dates}


def native_parts(data):
    dates, points = [], []
    for view in data:
        n = view['Size']
        dates.append(n)
        by_key = {}
        for k, v in view['Windows'].items():
            section = unpack(v['Keys']).split(b'\n\n',1)[0]+b'\n'
            pages = []
            cursor = n
            for row in v['Pages'] or []:
                body = unpack(row)
                cursor = Page.parse(body, 0, cursor).positions[0]
                pages.append((body,cursor))
            by_key[k] = section, pages
        points.append(by_key)
    return dates, points


def lookups(bands, choices, dates):
    require(len(bands) == len(choices), 'incomplete assignments')
    lowest = {}
    for b, s in zip(bands, choices, strict=True):
        require(type(s) is int and s in (0,1) and b.hi <= dates[s], 'an old view cannot certify this band')
        lowest[s,b.key] = min(lowest.get((s,b.key), b.lo), b.lo)
    return sorted(lowest.items())


def indexed_evidence(capture, trace, bands, choices, dates):
    found, page_no, pages = [], {}, []
    scopes = lookups(bands,choices,dates)
    for (side,key), low in scopes:
        section, chain = trace[side][key]
        ids = []
        for body,first in chain:
            if body not in page_no:
                page_no[body] = len(pages)
                pages.append(body)
            ids.append(page_no[body])
            if first <= low:
                break
        found.append([section,ids])
    states = [unpack(x) for x in capture['States']]
    old = any(s == 0 for (s,_),_ in scopes)
    encoded_plan = sum(s << i for i,s in enumerate(choices)).to_bytes((len(choices)+7)//8,'little')
    # Both states have their own signed dated checkpoint: the native client
    # requires the last entry of each checkpoint. The final two-leaf output
    # tree links the two states and needs an opaque sibling only for late-only.
    return [encoded_plan, [unpack(capture['Early']) if old else b'',unpack(capture['Final'])], states if old else [None,states[1]],
            b'' if old else TreeHash.leaf(states[0]),found,pages]


def indexed_answers(evidence, requests, dates, binary, trust):
    bits, final, states, opaque, rows, pages = evidence
    bands = elementary(requests,dates)
    require(len(bits)==(len(bands)+7)//8 and int.from_bytes(bits,'little')>>len(bands)==0, 'bad routing bitmap')
    choices = [(bits[i//8]>>(i%8))&1 for i in range(len(bands))]
    scopes = lookups(bands,choices,dates)
    checks, references = [], set()
    for ((side,key),low),(body,indices) in zip(scopes,rows,strict=True):
        require(all(type(i) is int and 0 <= i < len(pages) for i in indices), 'invalid native page index')
        references.update(indices)
        checks.append(dict(Side=side,Key=key,Low=low,Section=b64(body),Pages=[b64(pages[i]) for i in indices]))
    require(references==set(range(len(pages))), 'unused native page')
    wire = dict(Early=b64(final[0]),Final=b64(final[1]),States=[b64(v) if v is not None else None for v in states],Opaque=b64(opaque),Lookups=checks)
    result = run([binary,'cold-read',trust],input=json.dumps(wire).encode(),capture_output=True)
    require(result.returncode == 0, 'stock VIndex cold verification failed: ' + result.stderr.decode()[:600])
    decoded = json.loads(result.stdout)
    roots = {}
    for side in set(choices):
        require(decoded['Sizes'][side] == dates[side], 'unexpected authenticated VIndex history size')
        roots[dates[side]] = bytes.fromhex(decoded['Roots'][side])
    lists = {item:sorted(ps or []) for (item,_),ps in zip(scopes,decoded['Positions'],strict=True)}
    segments = [[p for p in lists[s,b.key] if b.lo<=p<b.hi] for s,b in zip(choices,bands,strict=True)]
    out = [[p for b,ps in zip(bands,segments,strict=True) if b.key==w.key and w.lo<=b.lo and b.hi<=w.hi for p in ps] for w in requests]
    return roots,out


def decode_cold(packet, case, requests, dates, config, binary, trust, legacy):
    mode, external, evidence, payloads, hashes = packet
    _,policy_trust,_,wasm,vm,go = config
    end = dates[-1]
    if mode=='stock':
        roots,answers=indexed_answers(evidence,requests,dates,binary,trust)
    elif mode=='gopherwatch-v0.1.0':
        require(case=='go','wrong deployed source')
        roots,answers=deployed_answers(evidence,requests,end,legacy)
    elif mode=='gopherwatch-two-dates':
        require(case=='go','incorrect public origin')
        roots,answers=deployed_joint_answers(evidence,requests,end,legacy)
    elif mode=='full-replay':
        require(evidence is None and len(payloads)==end and hashes==[], 'incomplete signed raw replay')
        targets={w.key.encode('ascii') for w in requests}
        present={k:[] for k in targets}
        with policy(vm,wasm,policy_trust.policy) as mapper:
            for i in range(0,end,64):
                mapped=mapper(payloads[i:i+64]); require(len(mapped)==len(payloads[i:i+64]),'wrong mapper cardinality')
                for j,ks in enumerate(mapped):
                    for k in targets.intersection(ks):
                        present[k].append(i+j)
        answers=[[p for p in present[w.key.encode('ascii')] if w.lo<=p<w.hi] for w in requests]
        roots={}
    else:
        raise ValueError('unknown cold format')
    ps=list(range(end)) if mode=='full-replay' else sorted({p for hits in answers for p in hits})
    stops={w.hi for w in requests}|set(roots)
    words=iter(hashes)
    actual=raw_frontier(end,stops,ps,payloads,lambda a,n:next(words,None))
    require(next(words,None) is None and all(actual[s]==h for s,h in roots.items()), 'index and signed original disagree')
    authenticate_raw(case,end,actual[end],external,go)
    records=dict(zip(ps,payloads,strict=True))
    return [[(p,records[p]) for p in hits] for hits in answers],actual
