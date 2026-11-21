"""Check bounded original-prefix covers, their exact work and localization across different covers."""

from itertools import accumulate
import json

from checkpoint_manifest import starting_peaks
from checkpoint_service import State
from ct_cold_disclosure import TreeHash
import external_prefix_boundaries as boundary
import external_prefix_caps as caps
from external_prefix_work import WorkAtoms
from packed_digit_runs import require
from prefix_compaction_cost import evaluate, uniform_schedule, weighted_optimum
from rank_page_cover import Directory
import rfc_source_batch as rfc
from weighted_prefix_archive import Archive


CTX = caps.hashed(b"group budget tests")


def view(state):
    return boundary.state_digest(CTX, state)


def mapped(old, rows):
    root = old
    for row in rows:
        root = caps.hashed(b"update mapping", root, row)
    return root


def step(macro, span, count, data):
    if not data:
        require(span.hi < count and span.before == span.after == macro.before, "wrong waiting step")
        return
    start, finish, rows, peaks = caps.decode(data)
    old, new = State.decode(start), State.decode(finish)
    require(span.hi == count and old.size+len(rows) == new.size and view(old) == span.before == macro.before
            and view(new) == span.after == macro.after, "wrong original block")
    shape = rfc.phase(old.size,len(rows))
    leaves = [TreeHash.leaf(v) for v in rows]
    require(rfc.append(old.size,old.raw,tuple(peaks),len(rows),shape,rfc.build_roots(leaves,shape)) == new.raw
            and mapped(old.mapping,rows) == new.mapping, "wrong original transition")


def rejected(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("accepted an invalid prefix")


class Fixture:
    def __init__(self, count):
        self.tree = Directory(TreeHash, True)
        self.states = [State(0, TreeHash.empty, caps.hashed(b"initial directory"))]
        self.bodies = []
        for i in range(count):
            old = self.states[-1]
            rows = [f"original-{i}-{j}".encode() for j in range(1+i%3)]
            for row in rows:
                self.tree.append_leaf(TreeHash.leaf(row))
            size = old.size+len(rows)
            new = State(size, self.tree.at(size).root, mapped(old.mapping,rows))
            self.states.append(new)
            self.bodies.append(caps.encode([old.encode(),new.encode(),rows,starting_peaks(self.tree,old.size)]))

    def spans(self, states):
        return [caps.Span(i,i+1,view(a),view(b)) for i,(a,b) in enumerate(zip(states,states[1:]))]

    def inputs(self, weights):
        for macro, weight, body in zip(self.spans(self.states),weights,self.bodies,strict=True):
            parts = []
            for j in range(weight):
                stop = macro.after if j+1 == weight else macro.before
                span = caps.Span(j,j+1,macro.before,stop)
                parts.append([span.wire(), body if j+1 == weight else b""])
            yield macro, caps.encode(parts)

    def fine(self, header, atoms, raw):
        return boundary.fine_check(CTX,header,atoms,raw,lambda j:self.states[j].size)

    def verify(self, packet, count, slots, *, provisional=False):
        return caps.verify(CTX,view(self.states[0]),count,packet,step,atom_codec=WorkAtoms,group_limit=slots,
                           provisional=provisional,fine_check=self.fine,
                           check_boundaries=lambda hs,data:boundary.check(CTX,hs,data,provisional=provisional))

    def run(self, weights, slots, ratio=1, starts=None, *, bad_fine=False):
        inputs = list(self.inputs(weights))
        missing = []
        def restore(lo,hi):
            missing.extend(range(lo,hi))
            return inputs[lo:hi]
        def fine(span,atomic):
            data = boundary.fine_evidence(span,atomic,self.states,self.tree)
            if bad_fine and span.hi == len(inputs):
                rows = caps.decode(data)
                rows[2][-1][1][-1] = caps.hashed(b"changed raw piece")
                return caps.encode(rows)
            return data
        archive = Archive(CTX,view(self.states[0]),fine,group_limit=slots,cache_ratio=ratio,restore=restore)
        packets, jobs = [], []
        for i, (sp,body) in enumerate(inputs):
            tail = archive.tail_group(sp.after,body)
            hs = [g.header for g in archive.groups]+[tail.header]
            temporary = archive.publish(tail=tail,boundary=boundary.evidence(hs,self.states,self.tree,provisional=True))
            if not bad_fine:
                assert self.verify(temporary,i+1,slots,provisional=True) == sp.after
            group = archive.append(sp.after,body,start=None if starts is None else starts[i])
            jobs.append(group.header)
            hs = [g.header for g in archive.groups]
            packet = archive.publish(boundary=boundary.evidence(hs,self.states,self.tree))
            if not bad_fine:
                assert self.verify(packet,i+1,slots) == sp.after
            packets.append(packet)
            retained = sum(weights[j] for j in archive.cached)
            assert retained <= (sum(weights[:i+1])+ratio-1)//ratio
        assert evaluate(weights,[g.span.lo for g in jobs],slots)[0] == sum(g.mass for g in jobs)
        return packets, [g.header for g in archive.groups], jobs, sum(weights[j] for j in missing)

    def fine_states(self, headers, states):
        atomic = self.spans(states)
        opened = []
        for header in headers:
            atoms = atomic[header.span.lo:header.span.hi]
            span = caps.Span(header.span.lo,header.span.hi,atoms[0].before,atoms[-1].after)
            h = caps.Header(span,header.early,header.middle,header.mass)
            data = boundary.fine_evidence(span,atoms,states,self.tree)
            checked = self.fine(h,atoms,data)
            assert not opened or opened[-1] == checked[0]
            opened.extend(checked if not opened else checked[1:])
        return opened


def main():
    weights = (64,1,1,1,1,1,1,1)
    size = len(weights)
    fixture = Fixture(size)
    packets, headers, jobs, _ = fixture.run(weights,8)
    for ratio in (2,4,16,128):
        other, _, _, _ = fixture.run(weights,8,ratio)
        assert other == packets
    units, unit_headers, _, _ = fixture.run((1,)*size,8)
    assert [g.span.lo for g in headers] != [g.span.lo for g in unit_headers] and units[-1] != packets[-1]
    checks = 0
    for slots in (1,2,3,4,8):
        opt, starts = weighted_optimum(weights,slots)
        for plan in (starts, uniform_schedule(size,slots)):
            p, _, actual, _ = fixture.run(weights,slots,4,plan)
            assert len(p) == size and sum(g.mass for g in actual) == evaluate(weights,plan,slots)[0]
            if plan == starts:
                assert sum(g.mass for g in actual) == opt
            checks += len(p)
    wrong, _, _, _ = fixture.run(weights,8,bad_fine=True)
    rejected(lambda:fixture.verify(wrong[-1],size,8))
    rejected(lambda:fixture.verify(packets[-1],size,7))
    outer = caps.decode(packets[-1])
    changed = caps.Header(headers[0].span,headers[0].early,headers[0].middle,headers[0].mass+1)
    outer[0][0] = changed.wire()
    rejected(lambda:fixture.verify(caps.encode(outer),size,8))
    altered = list(fixture.states)
    for j in range(3,size+1):
        state = altered[j]
        altered[j] = State(state.size,state.raw,caps.hashed(b"changed directory",state.mapping))
    # Only evaluate fine disclosures for the false map. Its native transition is invalid.
    left = fixture.fine_states(headers,fixture.states)
    right = fixture.fine_states(unit_headers,altered)
    j = boundary.first_divergence(left,right)
    assert j == 2 and left[j] == right[j] and left[j+1] != right[j+1]
    containing = [next((h.span.lo,h.span.hi) for h in hs if h.span.lo <= j < h.span.hi)
                  for hs in (headers,unit_headers)]
    assert containing[0] != containing[1]
    weight_prefix = (0,*accumulate(weights))
    dyadic = sum(weight_prefix[t]-weight_prefix[t-(t & -t)] for t in range(1,size+1))
    print(json.dumps(dict(blocks=size,planned_prefix_checks=checks,greedy_weighted=sum(g.mass for g in jobs),
                          ordinary_binary=dyadic,containing_groups=containing,
                          invalid_packets_rejected=3), indent=2))


if __name__ == "__main__":
    main()
