"""Test owner catch-up and independent old-range queries, including forged historical links."""

from collections import Counter
from hashlib import sha256
from random import Random

from external_prefix_caps import decode, encode
from owner_bucket_bridges import Archive, LOW, HIGH, Table, audit, capacity, read_monitor, read_range
from owner_bucket_wire import pack, unpack
from owner_bucket_first import absence, read_absence


def rejected(fn):
    try:
        fn()
    except (ValueError,IndexError,TypeError):
        return
    raise AssertionError('changed authenticated evidence accepted')


def point(key, pos):
    return key.to_bytes(32,'big') + pos.to_bytes(8,'big')


def peaks(n):
    out, a = [], 0
    for j in reversed(range(n.bit_length())):
        if (n >> j) & 1:
            out.append((a,1 << j))
            a += 1 << j
    return out


def check():
    rng = Random(805116)
    checks = Counter()
    for cap in (1,3,7,'online'):
        arc = Archive(cap)
        for p in range(37):
            arc.append(point(rng.randrange(9),p),sha256(bytes([p])).digest())
        pins = {coord: t.anchor.table for coord,t in arc.tables.items()}
        for (a,n),tab in arc.tables.items():
            honest = sorted(arc.rows[a:a+n])
            assert [arc.row(a,n,i) for i in range(n)] == honest
            for p in range(a,a+n):
                q, v = arc.rows[p]
                for direct in (False,True):
                    for old in {0,n//2}:
                        proof = decode(encode(arc.monitor(a,n,p,q,old,independent=direct)))
                        read_monitor(tab.anchor,cap,p,q,v,proof,old,prior_tables=pins if direct else None)
                        checks['memberships'] += 1
                        live = arc.monitor(a,n,p,q,old,independent=direct,live_only=True)
                        packed = pack(tab.anchor,cap,p,q,v,live,old)
                        restored = unpack(tab.anchor,cap,p,q,v,decode(encode(packed)),old)
                        read_monitor(tab.anchor,cap,p,q,v,restored,old,prior_tables=pins if direct else None,live_only=True)
                        checks['compact_live_memberships'] += 1
                wrong = bytes(x ^ 1 for x in v)
                rejected(lambda: read_monitor(tab.anchor,cap,p,q,wrong,arc.monitor(a,n,p,q)))
                checks['wrong_owner_value'] += 1
            for key in range(11):
                win = (point(key,0), point(key,37))
                proof = decode(encode(arc.range_proof(a,n,win)))
                actual = read_range(tab.anchor,cap,win,proof)
                assert actual == [row for row in honest if win[0] <= row[0] < win[1]]
                checks['ranges'] += 1
                if len(proof)>1:
                    rejected(lambda: read_range(tab.anchor,cap,win,proof[1:]))
                    checks['missing_bucket'] += 1
        tab, l, r = (arc.tables[k] for k in ((0,32),(0,16),(16,16)))
        args = l.anchor,l.cells,r.anchor,r.cells
        original = decode(encode(tab.cells))
        spoof = decode(encode(original))
        spoof[0][4][0][1] = bytes(32)
        forged = Table(0,32,spoof,capacity(cap,32),l.anchor.digest(),r.anchor.digest())
        assert forged.anchor != tab.anchor
        rejected(lambda: audit(0,32,cap,spoof,*args))
        rejected(lambda: audit(0,32,cap,original,r.anchor,r.cells,l.anchor,l.cells))
        if len(spoof)>1:
            spoof = decode(encode(original))
            spoof[0][1] = HIGH
            rejected(lambda: audit(0,32,cap,spoof,*args))
        checks['forged_links_and_scopes'] += 2
        # A genuinely linked table can still contain an incorrect local data root.
        # Structural auditing must be combined with honest-owner or full input checks.
        spoof = decode(encode(original))
        spoof[0][3] = bytes(32)
        dishonest = audit(0,32,cap,spoof,*args)
        lookup = Table(0,32,spoof,capacity(cap,32),l.anchor.digest(),r.anchor.digest())
        assert dishonest == lookup.anchor and dishonest != tab.anchor
        q, v = arc.row(0,32,0)
        p = int.from_bytes(q[-8:],'big')
        packet = decode(encode(arc.monitor(0,32,p,q)))
        packet[0][0], packet[1][0][1] = lookup.opening(0), spoof[0]
        rejected(lambda: read_monitor(dishonest,cap,p,q,v,packet))
        checks['false_locally_audited_payload'] += 1
        q,v = arc.rows[0]
        compact = decode(encode(pack(tab.anchor,cap,0,q,v,arc.monitor(0,32,0,q,live_only=True))))
        compact[1][0].append(b'extra')
        rejected(lambda: unpack(tab.anchor,cap,0,q,v,compact))
        checks['extra_compact_field'] += 1
        clean, changed = Archive(cap), Archive(cap)
        for i in range(32):
            value = sha256(bytes([i])).digest()
            clean.append(point(777 if i==20 else i,i),value)
            changed.append(point(777 if i in (3,20) else i,i),value)
        q,v = clean.rows[20]
        window = (point(777,0),q)
        clean_root, changed_root = (ar.tables[0,32].anchor for ar in (clean,changed))
        check = absence(clean,0,32,20,window)
        read_absence(clean_root,cap,20,window,decode(encode(check)))
        # The true later registration is still a member after the injected older value.
        read_monitor(changed_root,cap,20,q,v,changed.monitor(0,32,20,q))
        rejected(lambda: read_absence(changed_root,cap,20,window,absence(changed,0,32,20,window)))
        rejected(lambda: read_absence(changed_root,cap,20,window,check))
        checks['reintroduced_earlier_owner_value'] += 2
    return dict(checks)


if __name__ == '__main__':
    print(check())
