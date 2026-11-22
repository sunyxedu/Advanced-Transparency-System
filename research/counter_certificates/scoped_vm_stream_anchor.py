"""Keep the final attachment in address order; fixed-size witness dictionaries can stay on external storage."""

from contextlib import contextmanager
import json
import subprocess

from packed_digit_runs import require
from scoped_many_pages import verify_many_reader
from scoped_vm_absolute import Frontier
from scoped_vm_fragment_closure import Residual
import scoped_vm_wire as wire
from vindex_history import digest


class LimitedReader:
    def __init__(self, file, size):
        self.file, self.remaining = file, size

    def take(self, n):
        require(0 <= n <= self.remaining, "over-read streaming patch")
        self.remaining -= n
        return wire.take(self.file,n)

    def number(self, size):
        return int.from_bytes(self.take(size),"big")

    def done(self):
        require(not self.remaining,"unused streaming patch bytes")


class NativeSink:
    def __init__(self, stream, siblings, pre, post):
        self.stream, self.siblings = stream, siblings
        self.pending = [(0,22)]
        self.previous = -1
        self.pages = self.outside = 0
        self.peak = 1
        stream.write(b"RVfold01" + pre + post)

    def opaque(self):
        d = next(self.siblings,None)
        require(digest(d),"missing native sibling")
        self.stream.write(b"\x00" + d)
        self.outside += 1

    def push(self, index, old, new):
        require(type(index) is int and self.previous < index < 1 << 22 and digest(old) and digest(new),
                "invalid streamed native row")
        self.previous = index
        while self.pending:
            start,height = self.pending.pop()
            if start + (1 << height) <= index:
                self.opaque()
            elif height:
                require(start <= index, "unordered streamed interval")
                self.stream.write(b"\x03")
                half = 1 << (height-1)
                self.pending.extend(((start+half,height-1),(start,height-1)))
                self.peak = max(self.peak,len(self.pending))
            else:
                require(start == index, "invalid leaf position")
                self.stream.write(b"\x01" + old if old == new else b"\x02" + old + new)
                self.pages += 1
                return
        raise ValueError("page after the end of the native tree")

    def finish(self):
        while self.pending:
            self.pending.pop()
            self.opaque()
        require(self.pages and next(self.siblings,None) is None, "invalid streamed frontier extent")


@contextmanager
def sink(host, sidecar, pre, post):
    with sidecar.open("rb") as file, subprocess.Popen([host],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                                        stderr=subprocess.PIPE) as child:
        frontier = Frontier(file,1)
        old, siblings = frontier.begin()
        require(old == pre, "different streamed initial image")
        visitor = NativeSink(child.stdin, siblings, pre, post)
        stats = {}
        try:
            yield visitor, stats
            visitor.finish()
            frontier.finish()
            child.stdin.close()
            result = child.stdout.read()
            require(child.wait() == 0 and result,"native streamed roots rejected")
            stats.update(json.loads(result))
            require(stats["pages"] == visitor.pages and stats["siblings"] == visitor.outside,
                    "incorrect streamed native cut")
        except BrokenPipeError as error:
            raise ValueError("native verifier rejected a streamed page or branch") from error
        finally:
            if not child.stdin.closed:
                try:
                    child.stdin.close()
                except BrokenPipeError:
                    pass


def attach(suite, roots, rows, footer, sidecar, pre, post, joins, openings, host):
    residual_cost = {}
    with sink(host, sidecar, pre, post) as (visitor, stats):
        if roots:
            with footer.open("rb") as proof, footer.open("rb") as supplements:
                length = wire.number(proof)
                require(0 < length <= footer.stat().st_size-4, "incorrect streamed proof length")
                supplements.seek(4+length)
                residual = Residual(suite,supplements,openings)
                def emit(desc):
                    for row in residual.rows(desc):
                        visitor.push(*row)
                root = verify_many_reader(suite, roots, LimitedReader(proof,length), work=joins, emit_union=emit)
                residual.finish()
                require(root.count == visitor.pages, "incorrect streamed union")
                residual_cost.update(recovered_from_stitch=residual.extractable, separately_opened_pages=residual.remaining,
                                     native_digest_table=residual.dictionary_count, stitch_wire_bytes=4+length,
                                     residual_wire_bytes=footer.stat().st_size-4-length)
        else:
            require(footer.stat().st_size == 0, "extra single-worker closure")
            for row in rows:
                visitor.push(*row)
        peak = visitor.peak
    depth = stats.pop("deepest_node")
    residual_cost.update(native_depth=depth, maximum_pending_intervals=peak)
    return stats, residual_cost
