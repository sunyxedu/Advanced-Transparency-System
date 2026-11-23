"""Verify one original cumulative source receipt and reconstruct historical index roots from its normalized groups."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack
from types import SimpleNamespace

import binary_historical_control as binary
import checkpoint_manifest as manifest
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
from monotone_graph import Reader
import nested_binary_control
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as groups
import rfc_source_batch as raw
import source_group_units


TAG = b"SWcarry1"


def _ref(r):
    tag = r.number(1)
    first = r.number(8)
    if tag == 0:
        return hist.Ref(first, first, 1, r.take(32))
    require(tag == 1, "unknown compact posting descriptor")
    ref = hist.Ref(first, r.number(8), r.number(8), r.take(32))
    require(ref.count > 1, "noncanonical compact posting descriptor")
    ref.encode()
    return ref


def _groups(r, terms):
    require(terms <= (len(r.data) - r.at) // 73, "truncated original posting catalogue")
    rows = tuple((r.number(32), _ref(r)) for _ in range(terms))
    require(len({key for key, _ in rows}) == terms, "repeated routed group in an original frame")
    return rows


def _payload(r, policy, base, count, terms):
    require(0 < count <= 1 << 20 and base + count < 1 << 64, "invalid original manifest size")
    roots = tuple(r.take(32) for _ in raw.aligned_widths(base, base + count))
    return manifest.Manifest(policy, base, count, roots, _groups(r,terms))


def frame_header(policy, tape, base):
    """Read the fixed statement and its raw tiles, without touching any group bodies."""
    r = Reader(tape)
    require(r.take(9) == b"CPWIT001\x04" and State.decode(r.take(72)).size == base,
            "wrong ordinary producer frame")
    statement = r.take(124)
    require(statement[:40] == b"CPSRC001" + policy and int.from_bytes(statement[40:48],"big") == base,
            "different original source statement")
    n = int.from_bytes(statement[48:56],"big")
    require(0 < n <= 1 << 20, "invalid original frame length")
    r.at += 32 * base.bit_count()
    tiles = tuple(r.take(32) for _ in raw.aligned_widths(base,base+n))
    return manifest.Header.original(policy,statement,tiles), r


def stored_frame(archive, index, start, stop, *, rows):
    """Reuse retained native group nodes; raw-only publishers can regenerate them from their records."""
    policy = archive.trust.policy
    ordinary = getattr(archive, "ordinary", None)
    retained = getattr(getattr(archive, "grouped", None), "group_nodes", None)
    if ordinary is None or not hasattr(ordinary,"tapes") or rows and retained is None:
        m, handles = manifest.make(policy,start,archive.raw[start:stop],archive.labels[start:stop])
        return manifest.Header.original(policy,m.statement(),m.roots), handles if rows else ()
    header, r = frame_header(policy,ordinary.tapes[index],start)
    require(start + header.count == stop, "different archived original frame")
    if not rows:
        return header, ()
    items = _groups(r,header.groups)
    m = manifest.Manifest(policy,start,header.count,header.tiles,items)
    require(m.statement() == header.statement, "different original frame groups")
    handles = tuple((key,retained[key,ref.first]) for key,ref in items)
    require(all(node.ref == ref for (_,node),(_,ref) in zip(handles,items,strict=True)),
            "stored posting nodes disagree with original frame")
    return header, handles


def source_headers(archive):
    views=archive.views["ordinary"]
    return tuple(stored_frame(archive,i,a.size,b.size,rows=False)[0]
                 for i,(a,b) in enumerate(zip(views,views[1:])))


def from_binary_job(trust, data):
    """Extract original source material from a publisher's unchanged BI witness. The directory witness is dispensable."""
    r = Reader(data)
    p = trust.rules()
    require(r.take(8) == b"BIinput1" and r.number(1) == 2 and r.number(1) == p.bits
            and r.take(r.number(4)) == trust.origin.encode() and r.take(32) == p.policy
            and r.take(32) == p.initial_vm and r.take(32) == trust.raw_image and r.number(8) == 0,
            "wrong complete source profile")
    initial = binary.genesis(p)
    require(r.take(72) == initial.state.encode() and r.take(32) == initial.vm, "different source genesis")
    steps = r.number(4)
    require(0 < steps < p.stride, "invalid original frame count")
    result = []
    base = 0
    for _ in range(steps):
        header, tape = frame_header(p.policy,r.take(r.number(4)),base)
        rows = _groups(tape,header.groups)
        m = manifest.Manifest(p.policy,base,header.count,header.tiles,rows)
        require(m.statement() == header.statement, "unbound producer manifest contents")
        result.append(m)
        base += header.count
    r.done()
    return tuple(result)


def encode(manifests):
    """The policy, initial state, previous sizes and manifest hashes can be recovered by the recipient."""
    output = bytearray(TAG)
    for m in manifests:
        require(not m.tree_catalogue, "expected the authenticated flat original manifest")
        output.extend(pack(">II", m.count, len(m.rows)))
        output.extend(b"".join(m.roots))
        output.extend(m.entries())
    return bytes(output)


@dataclass(frozen=True)
class Projection:
    manifests: tuple
    by_key: dict
    binary: tuple
    grouped: object
    binary_views: tuple
    grouped_views: tuple


@dataclass(frozen=True)
class Carry:
    trust: object
    size: int
    epochs: int
    target: bytes


def authenticate(trust, receipt, host):
    """Use the independently installed source image and policy for the one full native execution receipt."""
    p = trust.rules()
    require(trust.parts[2] == 2 and p.initial_vm == sha256(b"CPCHAIN0").digest(), "expected cumulative source ABI")
    journal = Reader(verified_journal(host, trust.raw_image.hex(), receipt))
    require(journal.take(8) == b"CPCARRY1" and journal.take(32) == p.policy, "unexpected original mapper journal")
    size, epochs, target = journal.number(8), journal.number(4), journal.take(32)
    journal.done()
    require(0 < epochs < p.stride, "unsupported certified frame count")
    return Carry(trust, size, epochs, target)


def disclose(source, signed, packet, sumdb=None):
    """Open the certified manifest chain before exposing either native table."""
    trust = source.trust
    p = trust.rules()
    r = Reader(packet)
    require(r.take(8) == TAG, "wrong original projection format")
    base = 0
    manifests = []
    for _ in range(source.epochs):
        m = _payload(r, p.policy, base, r.number(4), r.number(4))
        base += m.count
        manifests.append(m)
    r.done()
    return open_frames(source,tuple(manifests),signed,sumdb)


def open_frames(source, manifests, signed, sumdb=None):
    check_frame_chain(source,manifests)
    return _rebuild(source.trust, manifests, signed, sumdb)


def check_frame_chain(source,manifests):
    """Bind all supplied frame preimages to the already verified cumulative source."""
    p = source.trust.rules()
    chain, base = p.initial_vm, 0
    require(len(manifests)==source.epochs, "different certified publication count")
    for m in manifests:
        require(type(m) is manifest.Manifest and m.policy==p.policy and m.base==base and not m.tree_catalogue
                and len({key for key, _ in m.rows})==len(m.rows), "different original normalized frame")
        chain = sha256(b"CPCHAIN1" + chain + m.statement()).digest()
        base += m.count
    require((base, chain) == (source.size, source.target), "disclosure does not open the certified original source")


def verify(trust, receipt, host, signed, packet, sumdb=None):
    return disclose(authenticate(trust, receipt, host), signed, packet, sumdb)


def _histories(trust, manifests):
    p = trust.rules()
    ordinary = nested_binary_control.Archive(joint_only=True)
    binary_history = Directory(TreeHash, True)
    registered = groups.Archive(p, None, None, grouped=True, joint_births=True)
    endpoints = [binary.genesis(p)]
    initial = registered.states[0]
    grouped_views = [groups.View(0, initial.root, initial.cut, *registered.roots[0])]
    peaks, by_key = [], {}
    chain = p.initial_vm
    for i, m in enumerate(manifests, 1):
        j = m.statement()
        after = sha256(b"CPCHAIN1" + chain + j).digest()
        frame = SimpleNamespace(before=chain, after=after, journal=j)
        before_peaks = tuple(h for _, h in peaks)
        stamp, units = source_group_units.advance(p, registered.states[-1].cut, i, frame, m, before_peaks)
        s = registered.apply_units(frame, (before_peaks, m), stamp, units)
        registered.release_through(i)
        grouped_views.append(groups.View(i, s.root, s.cut, *registered.roots[-1]))
        for width, value in zip(raw.aligned_widths(m.base, m.base + m.count), m.roots, strict=True):
            raw.push_aligned(peaks, width, value)
        require(raw.fold(tuple(h for _, h in peaks)) == s.cut.raw, "inconsistent original source prefix")
        ordinary.add(tuple((key, hist.Node(ref)) for key, ref in m.rows), referenced_cut=True)
        state = State(s.cut.size, s.cut.raw, ordinary.joint.root)
        binary_history.append_leaf(binary.record(p, i, state, after))
        endpoints.append(binary.Endpoint(i, state, after, binary_history.root()))
        for key, ref in m.rows:
            by_key.setdefault(key, []).append((i, ref))
        chain = after
    return by_key,endpoints,registered.states[-1],tuple(grouped_views)


def _rebuild(trust, manifests, signed, sumdb):
    p=trust.rules()
    by_key,endpoints,last,grouped_views=_histories(trust,manifests)
    n,root=signed_link(trust.origin,signed,last.cut,sumdb)
    return Projection(manifests,by_key,(p,endpoints[-1],n,root),groups.VerifiedGroupSource(p,last,n,root),
                      tuple(s.state for s in endpoints),grouped_views)


def open_issued_frames(source,manifests,issuer,verified):
    """Use the signed origin already checked by the stock native issuer verifier."""
    check_frame_chain(source,manifests)
    p=source.trust.rules()
    by_key,endpoints,last,grouped_views=_histories(source.trust,manifests)
    require(issuer in ('ordinary','grouped') and verified[0].scope==p.scope and
            (endpoints[-1] if issuer=='ordinary' else last)==verified[1],
            'typed issuer endpoint including historical states and raw head differs')
    n,root=verified[2:]
    return Projection(manifests,by_key,(p,endpoints[-1],n,root),groups.VerifiedGroupSource(p,last,n,root),
                      tuple(s.state for s in endpoints),grouped_views)
