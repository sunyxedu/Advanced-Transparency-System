"""An original-BI cold receiver for a single-cover query and jointly acquired raw occurrences."""

from bisect import bisect_right
from collections import defaultdict

from ct_balance_log import route
import external_prefix_caps as wire
from monotone_graph import Reader
from multihead_repair_receiver import transport
from ordered_batch_reader import OrderedBatch, elementary, output
from ordered_view_evidence import Names, OrderedView, read_view
from packed_digit_runs import require
from progressive_bi_source import distinct, frame, verify_authority
from purchased_view_cut import Terms, exact_raw, solve
from rank_envelope_batch import batch_positions
from reader_raw_cover import read_cover
import shared_issuance_cover as issuances
import shared_window_inputs as raw_pins
from shared_window_service import checked_requests


class ArchivedBatch(OrderedBatch):
    """Prepare the established BI prelude from posting ranks and reusable per-record raw prices."""

    def __init__(self, data, questions, archive):
        self.data = data
        self.questions = questions
        self.qs = distinct(questions)
        self.names = Names({q[0] for q in self.qs})
        self.last = data.sources['ordinary'][1]
        self.size = self.last.state.size
        self.view_width = max(1, (self.last.index.bit_length() + 7) // 8)
        self.pos_width = max(1, (self.size.bit_length() + 7) // 8)
        self.preludes = {}
        self.pool = set()
        queries = defaultdict(list)
        for q in self.qs:
            queries[route(q[0])].append(q)
        self.latest = {}
        for key, local in queries.items():
            history = None
            if key in data.ordinary.versions:
                dates, versions = data.ordinary.versions[key]
                i = bisect_right(dates, self.size) - 1
                if i >= 0:
                    history = versions[i].history
            windows = [(self.size, q[1], q[2], q[3]) for q in local]
            if history is not None:
                self.pool.update(batch_positions([history], windows))
            for q, window in zip(local, windows, strict=True):
                if q[3]:
                    prior = batch_positions([history], [window]) if history is not None else ()
                    self.latest[q] = prior[0] if prior else None
        self.hints = b''.join((0 if self.latest[q] is None else 1 + self.latest[q]).to_bytes(self.pos_width, 'big')
                              for q in self.qs if q[3])
        self.raw = archive.query(self.size, self.pool)
        require(self.raw.root.digest == self.last.state.raw, 'retained raw prices belong to a different source')


class AllRows:
    """Every licensed position is available for purchase without allocating its list for each routed key."""

    def __init__(self, size):
        self.positions = range(size)

    def get(self, key, default):
        return self.positions


class SingleCover:
    def __init__(self, batch, epoch):
        require(1 <= epoch <= batch.last.index, 'unpublished cover')
        self.batch = batch
        self.epoch = epoch
        self.segments = elementary(batch.qs, batch.latest, ())
        size = batch.data.views['ordinary'][epoch].size
        require(all(hi <= size for _, _, hi in self.segments), 'cover ends before an actual question')
        self.terms = None
        self.original_terms = 0
        if self.segments:
            # Enabling every historical P also prices unpaid occurrences outside the requested windows.
            available = AllRows(size)
            view = OrderedView(batch.data.ordinary, epoch, self.segments, available.positions, batch.names,
                               free_by_key=available)
            self.original_terms = len(view.tree.nodes)
            self.terms = Terms.ordered(view).prune()

    def plans(self):
        batch = self.batch
        plan = solve(batch.raw, batch.pool, self.terms)
        yield 'joint', plan.raw, plan.native, plan.bought, plan.vertices, plan.implications
        # Every legal raw plan covers the outputs and all occurrences remain attainable by
        # sending the full corpus. These endpoint spans suffice for strict lexicographic priority.
        if self.terms:
            native_max = len(self.terms.fixed(batch.pool)[0])
            native_min = len(self.terms.fixed(range(batch.size))[0])
        else:
            native_min = native_max = 0
        native_span = native_max - native_min
        raw_span = batch.raw.root.all_cost - batch.raw.cost(0)
        for name, rw, nw in [('raw-first', native_span + 1, 1),
                             ('native-first', 1, raw_span + 1)]:
            plan = solve(batch.raw, batch.pool, self.terms, raw_weight=rw, native_weight=nw)
            yield name, plan.raw, plan.native, plan.bought, plan.vertices, plan.implications
        for name, buys in [('outputs-only', batch.pool), ('all-raw', set(range(batch.size)))]:
            native = self.terms.fixed(buys)[0] if self.terms else b''
            yield name, exact_raw(batch.raw, buys), native, buys, 0, 0

    def pack(self, raw, native):
        require(bool(native) == bool(self.segments), 'mismatched native frame')
        batch = self.batch
        return (b'PRview01' + self.epoch.to_bytes(batch.view_width, 'big') + batch.hints
                + frame(batch.prelude((self.epoch,))) + frame(raw) + (frame(native) if native else b''))


def read(source, trust, questions, packet):
    rules, last, _, _ = source
    require(trust.parts[2] == 2 and rules.scope == trust.rules().scope, 'different original BI authority')
    r = Reader(packet)
    require(r.take(8) == b'PRview01', 'invalid purchased-evidence program')
    e = r.number(max(1, (last.index.bit_length() + 7) // 8))
    require(1 <= e <= last.index, 'unpublished source view')
    qs = distinct(questions)
    width = max(1, (last.state.size.bit_length() + 7) // 8)
    latest = {}
    for q in qs:
        if q[3]:
            value = r.number(width)
            latest[q] = value - 1 if value else None
    extra, issued, bridges = wire.decode(r.take(r.number(4)))
    mandatory = {q[0] for q in questions}
    require(extra == sorted({e} - mandatory), 'unbound original view selector')
    views = issuances.verify(source, sorted(mandatory | {e}), issued)
    pins = checked_requests('ordinary', questions, source, views)
    certified = {v.size: v.raw for v in views.values()}
    certified[last.state.size] = last.state.raw
    raw_pins.verify(pins, certified, {}, bridges)
    rows = read_cover(last.state.size, 0, last.state.raw, r.take(r.number(4)))
    segments = elementary(qs, latest, ())
    answers = []
    if segments:
        names = Names({q[0] for q in qs})
        answers = read_view(views[e], names, rows, r.take(r.number(4)), segments)
    r.done()
    return output(questions, latest, segments, answers)


def cold(trust, image, host, notes, questions, packet):
    fields = transport(packet)
    require(type(fields) is list and len(fields) == 4 and fields[0] == b'PRcold01',
            'invalid original purchased-evidence session')
    _, receipt, signed, proof = fields
    source = verify_authority(trust, image, host, notes, receipt, signed)
    return read(source, trust, questions, proof)
