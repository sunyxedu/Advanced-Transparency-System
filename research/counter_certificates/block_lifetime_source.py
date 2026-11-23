"""Derive delayed roots from successive verified mapper prefixes and read exact original byte windows."""

from bisect import bisect_right
from dataclasses import dataclass

from block_lifetime_directory import Publisher, Row, answer
import bulk_patricia_source as original_reader
from ct_balance_log import route
import external_prefix_caps as wire
from lifetime_transpose import Ref
from later_cover_directory import Boundary
import named_patricia_source
import nested_binary_control as typed
import nested_terminal
from packed_digit_runs import require
import shared_manifest_source as carry


@dataclass(frozen=True, slots=True)
class Pin:
    epoch: int
    view: object
    grouped: object
    cover_epoch: int
    cover_view: object
    root: Ref


class Releases:
    def __init__(self, width, *, covering=False):
        self.publisher = Boundary(width) if covering else Publisher(width)
        self.covering = covering
        self.frontiers = {}
        self.views = ()
        self.grouped = ()
        self.statements = ()
        self.scope = None

    def accept(self, trust, host, notes, receipt, signed, opened):
        scope = trust.rules().scope
        require(self.scope in (None, scope), 'source scope changed')
        source = carry.verify(trust, receipt, host, signed, opened, notes)
        statements = tuple(m.statement() for m in source.manifests)
        known = len(self.statements)
        require(known < len(statements) <= known + self.publisher.window, 'deadline exceeded or release reused')
        require(self.statements == statements[:known] and self.views == source.binary_views[:len(self.views)]
                and self.grouped == source.grouped_views[:len(self.grouped)],
                'previously verified original prefix changed')
        for m in source.manifests[known:]:
            updates = {}
            for k, descriptor in m.rows:
                if k not in self.frontiers:
                    self.frontiers[k] = nested_terminal.Frontier()
                item = self.frontiers[k].append_leaf(descriptor)
                updates[k.to_bytes(32, 'big')] = typed.head(item).posting
            self.publisher.append(updates)
        self.publisher.flush()
        self.statements = statements
        self.views = source.binary_views
        self.grouped = source.grouped_views
        self.scope = scope
        return tuple(self.pin(e) for e in range(known + 1, len(self.views)))

    def pin(self, e):
        require(type(e) is int and 0 <= e < len(self.views), 'release has not been authenticated')
        u = self.publisher.covered_at(e) if self.covering else e
        return Pin(e, self.views[e], self.grouped[e], u, self.views[u], self.publisher.roots[u])


class Points:
    def __init__(self, reader):
        self.reader = reader

    def proof(self, epoch, name):
        key = route(name).to_bytes(32, 'big')
        row, path = self.reader.open(epoch, key)
        return wire.encode([row.key, row.head, row.following,
                            [[side, ref.count, ref.digest] for side, ref in path]])


def respond(reader, original, query, kind, *, covering_epoch=None):
    epoch, n, raw, name, lo, hi, latest, mapping = query
    view = original.views['ordinary'][epoch]
    require(kind in ('ordinary', 'grouped'), 'wrong source kind')
    expected = view.mapping if kind == 'ordinary' else original.views['grouped'][epoch].root
    require(expected == mapping, 'wrong original directory root')
    u = epoch if covering_epoch is None else covering_epoch
    require(epoch <= u < len(original.views['ordinary']), 'wrong covering release')
    cover = original.views['ordinary'][u]
    part = None
    history = original.ordinary.versions.get(route(name))
    if history:
        dates, roots = history
        i = bisect_right(dates, cover.size) - 1
        if i >= 0:
            part = roots[i]
    return named_patricia_source.response(Points(reader), u, (name,n,raw,lo,hi,latest), part,
                                          original.tree.at(view.size), original.raw)


def read(held, query, packet, kind):
    epoch, n, raw, name, lo, hi, latest, mapping = query
    view, root = held.view, held.root
    require(kind in ('ordinary', 'grouped'), 'wrong source kind')
    expected = view.mapping if kind == 'ordinary' else held.grouped.root
    require(epoch == held.epoch and expected == mapping, 'different independently held historical source root')
    require(type(n) is int and n <= view.size and (n != view.size or raw == view.raw),
            'requested interval exceeds the historical source cutoff')
    _, item, _, _, _ = wire.decode(packet)
    claimed = typed.head(original_reader.item(item)) if item is not None else None

    def verify_point(_layout, held, expected_name, opening):
        k, head, following, siblings = wire.decode(opening)
        proof = Row(k, head, following), tuple((side, Ref(count,digest)) for side,count,digest in siblings)
        expected = route(expected_name).to_bytes(32, 'big')
        bound = answer(held, expected, proof)
        require(bound == (claimed.posting if claimed else None), 'different source posting terminal')
        return claimed

    return named_patricia_source.read(None, root, view, (name,n,raw,lo,hi,latest), packet,
                                      verify_point=verify_point, posting_extent=held.cover_view.size)
