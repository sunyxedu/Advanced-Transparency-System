"""One trusted reader may run the same bounded workers, externally merge their actual rows and anchor the union."""

from contextlib import ExitStack
from hashlib import sha256
from heapq import merge
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory

from packed_digit_runs import require
from scoped_vm_groups import reader, verified_group
from scoped_vm_service import Frame, Ports
from scoped_vm_stream_anchor import sink
import scoped_vm_wire as wire


class CheckedFile:
    def __init__(self, file, domain):
        self.file = file
        self.hash = sha256(b"RVspill1"+domain)

    def write(self, value):
        self.hash.update(value)
        return self.file.write(value)

    def read(self, size):
        value = self.file.read(size)
        self.hash.update(value)
        return value


def spilled_rows(file, worker, expected):
    n = wire.number(file)
    previous = -1
    for _ in range(n):
        p, changed, a = wire.number(file), wire.number(file,1), wire.take(file,32)
        b = wire.take(file,32) if changed else a
        require(previous < p < wire.PAGES and changed <= 1 and (not changed or a != b),
                "invalid trusted worker row transfer")
        previous = p
        yield p, worker, a, b
    require(not file.read(1),"extra trusted worker rows")
    require(file.hash.digest() == expected,"external storage changed the verified worker rows")


def close_workers(files, stream_host, outer, pre, post):
    with ExitStack() as stack, sink(stream_host,outer,pre,post) as (visitor, stats):
        ordered = [spilled_rows(CheckedFile(stack.enter_context(path.open("rb")), domain),i,saved)
                   for i,(path,domain,saved) in enumerate(files)]
        index = None
        for p,_,a,b in merge(*ordered):
            if p != index:
                if index is not None:
                    visitor.push(index, entering, leaving)
                index, entering = p,a
            else:
                require(leaving == a,"trusted workers differ on shared memory")
            leaving = b
        require(index is not None,"empty original computation")
        visitor.push(index,entering,leaving)
        stack_peak = visitor.peak
    depth = stats.pop("deepest_node")
    return stats, depth, stack_peak


def verify(path, outer, profile, po2, pre, expected_exit, host, stream_host, max_cycles=None, max_pages=None):
    """Actual execution and its row files are inside this verifier's trust boundary."""
    ports = Ports()
    peak_p = peak_c = row_io = 0
    files = []
    with reader(path, po2) as packet, TemporaryDirectory() as local:
        require(not packet.siblings, "extra whole-frame frontier inside worker declarations")
        for i in range(packet.groups):
            raw, count, pages = packet.group()
            entries,cost = verified_group(host,profile,po2,raw,count,ports)
            require(len(entries)==pages,"unused local input")
            peak_p,peak_c = max(peak_p,pages),max(peak_c,cost)
            dest = Path(local)/str(i)
            domain = profile.abi + pre + pack(">I",i)
            with dest.open("wb") as output:
                checked = CheckedFile(output,domain)
                wire.emit_rows(checked,entries)
            row_io += dest.stat().st_size
            files.append((dest,domain,checked.hash.digest()))
            del raw, entries
        require(not packet.footer() and (max_cycles is None or peak_c <= max_cycles)
                and (max_pages is None or peak_p <= max_pages),"extra worker proof or exceeded capacity")
        anchored, depth, peak = close_workers(files,stream_host,outer,pre,packet.post)
        costs = dict(ports.counts(), wire_bytes=path.stat().st_size+outer.stat().st_size,
                     dictionary=packet.dictionary, group_initial_page_reads=packet.requests,
                     groups=packet.groups, peak_pages=peak_p, peak_cycles=peak_c, anchor=anchored,
                     external_worker_rows_written=row_io, external_worker_rows_read=row_io,
                     external_integrity_hash_input_bytes=2*(row_io+76*len(files)),
                     number_of_sorted_worker_streams=len(files), maximum_pending_intervals=peak, native_depth=depth)
        return Frame(ports.finish(pre,packet.post,expected_exit,packet.journal),packet.journal,costs)


def verify_pair(out,label,profile,po2,pre,expected_exit,host,stream_host,max_cycles,max_pages):
    paths = [out/f"anchored-{label}-{kind}.rv" for kind in ("version","content")]
    outer = out/"anchored-whole.refs"
    bounded = label != "whole"
    actual=verify(paths[1],outer,profile,po2,pre,expected_exit,host,stream_host,
                  max_cycles if bounded else None,max_pages if bounded else None)
    with ExitStack() as stack:
        a,b = [stack.enter_context(reader(p,po2)) for p in paths]
        def header(r):
            return r.count,r.post,r.journal,r.groups,r.siblings
        require(header(a)==header(b),"different trusted replay headers")
        for _ in range(a.groups):
            require(a.group()==b.group(),"page sharing changed a locally verified worker")
        require(not a.footer() and not b.footer(),"unexpected additional witness")
    costs=dict(actual.costs,version_wire_bytes=paths[0].stat().st_size+outer.stat().st_size,
               fits_budget=actual.costs["peak_cycles"]<=max_cycles and actual.costs["peak_pages"]<=max_pages)
    return Frame(actual.statement,actual.journal,costs)
