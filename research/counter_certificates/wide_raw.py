"""Own-byte raw-log Suite for retained wide fusion-buffer headers.

The general semantic bridge and independent replay transitions are shared
with the prior diagnostic. Only the bound index representation changes.
The certification registry remains an explicit external trust premise.
"""

import check_selective_raw as raw
import wide_pending_buffer as pending
import wide_buffer_tree as tree
import wide_retention as retained


class BoundProfile(tree.Profile):
    def __init__(self, word_bits, arity, b, t, context):
        super().__init__(word_bits, arity, b, t)
        self.identity += b'\x00ats-wide-selective-raw-v1\x00'+raw.hash_bytes(context)
        self.nil = self.hash(b'nil', b'')


class ReplayIndex(raw.ReplayIndex):
    """Use the separate iterative raw replay, never the producer transition."""

    def __init__(self, suite):
        self.p, self.spans = suite.p, suite.spans
        self.nodes, self.next_header = [], 0
        self.rows = self.distinct = 0
        self.ledger = pending.Ledger(self.p)
        self.root = self.create(0, 0, None)

    def create(self, level, lo, parent):
        node = tree.Node(self.p, len(self.nodes), level, lo, self.spans[level], parent)
        self.nodes.append(node)
        self.seal(node)
        return node


class Suite(raw.Suite):
    def __init__(self, config, source_profile, b=2, t=1, threshold=64,
                 word_bits=256, arity=4):
        self.word_bits, self.arity = word_bits, arity
        super().__init__(config, source_profile, b, t, threshold)

    def index_config(self, b, t, threshold):
        return dict(version='ats-wide-selective-raw-v1', fanout=b, packing=t,
                    freeze=threshold, word_bits=self.word_bits, arity=self.arity)

    def index_profile(self, b, t):
        return BoundProfile(self.word_bits, self.arity, b, t, self.ctx)

    def make_store(self):
        return retained.Store()

    def make_index(self, store):
        return retained.StreamingIndex(self.word_bits, self.arity, self.p.b,
                                       self.p.t, store, self.p)

    def make_archive(self, store):
        return retained.Archive(store, self.spans)

    def make_replay_index(self):
        return ReplayIndex(self)

    def verify_index(self, root, slot, proof):
        return tree.verify(self.p, self.spans, root, slot, proof)


def example_suite(b=2, t=1, threshold=64):
    config = {k: raw.sha256(k.encode()).hexdigest() for k in
              ('mapper_id', 'source_id', 'source_format', 'roster_id')}
    config.update(auditors=4, faults=1, quorum=3)
    return Suite(config, dict(version='net-belt-raw-v1', word_bits=16,
                              budget_bits=256, count_limit=8191), b, t, threshold)
