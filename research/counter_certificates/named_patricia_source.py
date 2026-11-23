"""Attach original-name Patricia history to an existing cumulative semantic issuer by disclosing true group and name openings."""

from pathlib import Path
from tempfile import TemporaryDirectory

import bulk_patricia_source as disk
import external_prefix_caps as caps
from named_prefix_patricia import Archive, verify
import nested_binary_control as typed
import nested_terminal as terminal
from packed_digit_runs import require
from rfc_catalog_query import consistency_path, verify_consistency
import shared_manifest_source as carry


def authorize(layout, trust, host, notes, packet):
    """Rebuild actual shape and contents from a stock CPCARRY and first-occurrence preimages, with zero future inputs."""
    tag, physical, signed, normalized, new_names = caps.decode(packet)
    require(tag == b'NPsrc001' and type(new_names) is list, 'invalid original-name archive authority')
    with TemporaryDirectory() as temp:
        receipt = Path(temp)/'source.receipt'; receipt.write_bytes(physical)
        source = carry.verify(trust,receipt,host,signed,normalized,notes)
    original = source.binary_views; known = {}; state = Archive(layout); post = {}; at = 0
    for i,(frame,held) in enumerate(zip(source.manifests,original[1:],strict=True),1):
        updates = []
        for k,ref in frame.rows:
            if k not in known:
                if layout.prefix:
                    require(at < len(new_names), 'missing true first-occurrence name')
                    name = new_names[at]; at += 1
                else: name = None
                known[k] = name; post[k] = terminal.Frontier()
            post[k].append_leaf(ref); updates.append((known[k],k,typed.head(post[k].root)))
        result = state.append(updates)
        if layout.prefix == 0:
            require(result == held.mapping, 'native hash-only directory changed')
    require(at == len(new_names),'unused original names'); return state,original


def response(archive, epoch, query, part, tree, rows):
    name, pin, raw_pin, low, high, latest = query
    n = tree.n
    require(0 <= low <= high <= pin <= n,'invalid original query')
    ancestors = bytearray(); bodies = []
    pending = [part.history] if part is not None and low < high else []
    while pending:
        term = pending.pop(); ref = term.ref
        if ref.last < low or ref.first >= high: continue
        if ref.count == 1:
            bodies.append(rows[ref.first]); continue
        l,r = term.children; ancestors.extend(l.ref.encode()+r.ref.encode())
        if latest: pending.append(r if r.ref.first < high else l)
        else: pending.extend((r,l))
    return caps.encode([archive.proof(epoch,name),part.item.encode() if part else None,bytes(ancestors),bodies,
                        b''.join(consistency_path(tree,pin))])


def read(layout, served_root, original, query, packet,*,verify_point=verify,posting_extent=None):
    name, pin, raw_pin, low, high, latest = query
    require(all(type(x) is int for x in (pin,low,high)) and 0 <= low <= high <= pin <= original.size and type(latest) is bool,
            'different original window')
    proof,item,ancestors,records,consistency = caps.decode(packet)
    require(type(consistency) is bytes and len(consistency)%32==0,'bad original raw pin bridge')
    verify_consistency(pin,original.size,raw_pin,original.raw,tuple(consistency[i:i+32] for i in range(0,len(consistency),32)))
    if posting_extent is None:
        posting_extent = original.size
    require(type(posting_extent) is int and original.size <= posting_extent < 1 << 64,
            'invalid licensed posting extent')
    head = verify_point(layout,served_root,name,proof)
    value = disk.item(item) if item is not None else None
    require(typed.head(value)==head and (value is None or value.ref.last < posting_extent),'different original posting head')
    return disk.posting_read(value.ref if value else None,low,high,latest,ancestors,records)
