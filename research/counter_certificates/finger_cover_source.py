"""Register two-ended occurrence heads against original CARRY groups and the original release clock."""

from hashlib import sha256
from time import process_time
from types import SimpleNamespace

from block_lifetime_source import Releases
import external_prefix_caps as wire
from finger_posting import Archive
import nested_binary_control as typed
import nested_postings
from packed_digit_runs import require
import shared_manifest_source as carry
from shared_order_source import records
from two_end_kraft_posting import Archive as KraftPosting


class FingerReleases(Releases):
    domain = b"FPsched1"
    archive_type = Archive
    def __init__(self, width):
        super().__init__(width, covering=True)
        self.logs, self.versions = {}, {}
        self.occurrences = self.canonical_joins = self.wrapped_heads = 0
        self.normalized_cpu = self.finger_cpu = self.group_authority_cpu = self.outer_cpu = 0

    def accept(self, trust, host, notes, receipt, signed, opened, incidence=None):
        start = process_time()
        verified = carry.verify(trust, receipt, host, signed, opened, notes)
        self.group_authority_cpu += process_time() - start
        return self.accept_verified(trust, verified, incidence)

    def accept_verified(self, trust, source, incidence):
        scope = trust.rules().scope
        require(self.scope in (None, scope), "different original source")
        statements = tuple(m.statement() for m in source.manifests)
        known = len(self.statements)
        require(known < len(statements) <= known + self.publisher.window and self.statements == statements[:known],
                "different original cut or exceeded delay")
        require(self.views == source.binary_views[:len(self.views)] and self.grouped == source.grouped_views[:len(self.grouped)],
                "different original native history")
        self.install_frames(source.manifests[known:], incidence)
        self.statements = statements
        self.scope, self.views, self.grouped = scope, source.binary_views, source.grouped_views
        if not self.schedules:
            self.schedules.append(sha256(wire.encode([self.domain, scope, self.publisher.window])).digest())
        seal = sha256(wire.encode([b"FPflush1", self.schedules[-1], known, len(statements), self.views[-1].encode(),
                                  self.grouped[-1].root, self.grouped[-1].cut.wire()])).digest()
        self.schedules.extend([seal] * (len(statements) - known))
        return tuple(self.pin(e) for e in range(known + 1, len(self.views)))

    def install_frames(self, manifests, incidence):
        """Caller supplies the previously authenticated frame inputs, or genuine mapper replay as separately identified."""
        start = process_time()
        rows = []
        for p, h, names in incidence:
            require(type(names) is list and all(type(v) is bytes and len(v) == 32 for v in names),
                    "malformed normalized original routes")
            rows.append([p, h, [int.from_bytes(v, "big") for v in names]])
        # Reconstruct the actual canonical count/position/hash root of every group in every new source manifest.
        facts = records(manifests, rows)
        self.normalized_cpu += process_time() - start
        self.occurrences += len(facts)
        self.canonical_joins += len(facts) - sum(len(m.rows) for m in manifests)
        index = 0
        for m in manifests:
            start = process_time()
            through = m.base + m.count
            while index < len(facts) and facts[index][0] < through:
                p, key, h = facts[index]
                if key not in self.logs:
                    self.logs[key] = self.archive_type()
                self.logs[key].append(p, h)
                index += 1
            edits = {}
            for key, _ in m.rows:
                part = self.logs[key].part()
                dates, versions = self.versions.setdefault(key, ([], []))
                dates.append(through)
                versions.append(part)
                edits[key.to_bytes(32, "big")] = typed.head(part.item).posting
            self.wrapped_heads += len(edits)
            self.finger_cpu += process_time() - start
            start = process_time()
            self.publisher.append(edits)
            self.outer_cpu += process_time() - start
        require(index == len(facts), "unadmitted future incidence")
        start = process_time()
        self.publisher.flush()
        self.outer_cpu += process_time() - start

    def serving_data(self, source):
        return SimpleNamespace(raw=source.raw, tree=source.tree, views={"ordinary": self.views, "grouped": self.grouped},
                               ordinary=SimpleNamespace(versions=self.versions))


class FingerGroups(FingerReleases):
    """Preserve each genuine NP group intact. Publishing requires only its source-confirmed root descriptor."""
    domain = b"FGsched1"

    def install_frames(self, manifests, material=None):
        for m in manifests:
            start = process_time()
            edits = {}
            for key, ref in m.rows:
                if key not in self.logs:
                    self.logs[key] = self.archive_type()
                node = material[key, ref.first] if material is not None else nested_postings.Node(ref)
                require(node.ref == ref, "wrong original group root")
                self.logs[key].append_node(node)
                part = self.logs[key].part()
                dates, versions = self.versions.setdefault(key, ([], []))
                dates.append(m.base + m.count)
                versions.append(part)
                edits[key.to_bytes(32, "big")] = typed.head(part.item).posting
                self.occurrences += ref.count
            self.wrapped_heads += len(edits)
            self.finger_cpu += process_time() - start
            start = process_time()
            self.publisher.append(edits)
            self.outer_cpu += process_time() - start
        start = process_time()
        self.publisher.flush()
        self.outer_cpu += process_time() - start


class KraftReleases(FingerReleases):
    domain = b"KFomega1"
    archive_type = KraftPosting
