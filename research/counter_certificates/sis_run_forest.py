"""Paced historical SIS vectors and nonadjacent prefix proofs from a partition of each compared run."""

import delayed_run_schedule as geometry
from dyadic_sis import Vector, interval
import external_prefix_caps as caps
from packed_digit_runs import require
import paced_row_forest as paced
import prefix_run_forest as prefix

Pin, advance, read, check_consistency = paced.Pin, paced.advance, paced.read, prefix.check_consistency


class OpeningJob:
    def __init__(self, backend, size, start, width, get_value):
        self.be, self.size, self.start, self.width, self.value = backend, size, start, width, get_value
        self.height = width.bit_length()-1
        self.used = 0
        self.limit = width*(2*self.height+1)
        self.z, self.points = {}, {}

    @property
    def done(self):
        return self.used == self.limit

    def step(self):
        require(not self.done, "finished SIS interval")
        b, table = self.size, self.be.bases[self.size]
        first = self.width*(self.height+1)
        if self.used < first:
            h, offset = divmod(self.used,self.width)
            k = self.start+offset
            heap = (b+k) >> h
            start, _ = interval(b, heap)
            contribution = table.z[heap][k-start] @ self.be.data(self.value(k)).astype(self.be.dtype,copy=False)
            if k == start:
                self.z[heap] = contribution
            else:
                self.z[heap] += contribution
        else:
            offset, h = divmod(self.used-first,self.height)
            i = self.start+offset
            other = ((b+i) >> h)^1
            term = table.t[i][h] @ self.z[other]
            if h == 0:
                self.points[i] = term
            else:
                self.points[i] += term
        self.used += 1

    def support(self):
        require(self.done,"unprepared SIS support")
        return self.z[(self.size+self.start)//self.width]

    def opening(self, i):
        require(self.done and self.start <= i < self.start+self.width, "unprepared SIS opening")
        return self.be.witness_wire(self.points[i] if self.height else self.be.empty_witness)


def partition(root, leaves, combine):
    """Yield each nonroot node of the full binary partition in postorder."""
    stack = []
    for span, value in leaves:
        while stack and stack[-1][0].height == span.height and stack[-1][0].start+span.width == span.start and (
                stack[-1][0].start % (2*span.width) == 0):
            left, other = stack.pop()
            yield left, other
            yield span, value
            span = geometry.Span(left.start,left.height+1)
            value = combine(other,value)
        stack.append((span,value))
    require(len(stack) == 1 and stack[0][0] == root, "incorrect dyadic partition")
    yield stack[0]


def partitions(prior, later, degree, old, new, extensions):
    """Derive every leaf from geometry; extensions occur in only the one crossing run."""
    old_items = iter(zip(prefix.cover(prior,degree),old,strict=True))
    extra = iter(extensions)
    marker = object()
    for whole, c in zip(prefix.cover(later,degree), new, strict=True):
        if whole.start >= prior:
            break
        start, stop = whole.start, whole.start+whole.width
        leaves = []
        while start < min(prior,stop):
            row = next(old_items, None)
            require(row is not None and row[0].start == start and start+row[0].width <= stop, "wrong older partition")
            leaves.append(row)
            start += row[0].width
        for span in prefix.suffix(start,stop):
            value = next(extra,marker)
            require(value is not marker,"missing SIS suffix")
            leaves.append((span,value))
        yield whole,c,leaves
    require(next(old_items, marker) is marker and next(extra, marker) is marker,"extra SIS prefix leaves")


class Profile(paced.Profile):
    def __init__(self, backend, context, horizon, *, arities=None, max_digit_bits=None):
        require(isinstance(backend,Vector), "expected the pinned SIS range setup")
        super().__init__(backend,caps.hashed(b"SS-range1",context),horizon,arities=arities,max_digit_bits=max_digit_bits)

    def make_job(self, rank, group, start, width, get_value):
        return OpeningJob(self.backend,self.degree(rank),start,width,get_value)

    def check_group(self, rank, base, prior, later, old_header, new_header, entry):
        require(type(entry) is list and len(entry) == 4 and all(type(v) is list for v in entry),"invalid SIS group prefix")
        before, after, extra, proofs = entry
        old = [c for _,c in prefix.checked_cover(self,rank,base,prior,old_header,before)]
        new = [c for _,c in prefix.checked_cover(self,rank,base,later,new_header,after)]
        be, b = self.backend, self.degree(rank)
        tape = iter(proofs)
        for whole, expected, leaves in partitions(prior,later,b,old,new,[be.unit(v) for v in extra]):
            for span,c in partition(whole,leaves,be.combine):
                if span == whole:
                    require(c == expected,"different SIS sum for the merged run")
                else:
                    wire = next(tape,None)
                    bound = span.width*be.parameters.bound*32*255
                    z = be.short(wire,bound)
                    heap = (b+span.start)//span.width
                    require(be.residue(be.bases[b].b[heap] @ z) == c,"incorrect short support in merged run")
        marker = object()
        require(next(tape,marker) is marker,"surplus SIS supports")


class Archive(prefix.Archive):
    def short_support(self, rank, base, span):
        be, b = self.p.backend, self.p.degree(rank)
        if span.height:
            return self.jobs[rank-1][base+span.start,span.height].support()
        value = self.children[rank-1][base+span.start]
        return be.bases[b].z[b+span.start][0] @ be.data(value).astype(be.dtype,copy=False)

    def group_packet(self, target, rank, base, prior, later):
        be, b = self.p.backend, self.p.degree(rank)
        before, after = self.elements(rank,base,prior), target.elements(rank,base,later)
        boundary = geometry.locate(later,b,prior-1)
        extra = []
        for span in prefix.suffix(prior,boundary.start+boundary.width):
            z = target.short_support(rank,base,span)
            extra.append(be.residue(be.bases[b].b[(b+span.start)//span.width] @ z))
        proofs = []
        for whole, _, leaves in partitions(prior,later,b,[be.unit(v) for v in before],[be.unit(v) for v in after],extra):
            for span,_ in partition(whole,leaves,be.combine):
                if span != whole:
                    proofs.append(be.witness_wire(target.short_support(rank,base,span)))
        return [before,after,[be.wire(c) for c in extra],proofs]
