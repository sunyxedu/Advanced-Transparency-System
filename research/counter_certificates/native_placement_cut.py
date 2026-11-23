"""Minimum-cost prover/receiver placement on a fixed live native expression DAG with shared transmissions."""

from collections import deque
from dataclasses import dataclass
from math import gcd

from packed_digit_runs import require
from rank_integer_flow import SparseClosure


@dataclass(frozen=True)
class Placement:
    cost: int
    prover: frozenset
    receiver: frozenset
    sent: frozenset
    prover_cost: int
    receiver_cost: int
    transfer_cost: int
    received_by_prover: frozenset = frozenset()
    input_cost: int = 0


def _compatible(model):
    positive = {i for i, v in model.fixed if v}
    zero = {i for i, v in model.fixed if not v}
    if not positive or not zero:
        return True
    arrows = [[] for _ in model.costs]
    for a, b in model.arcs:
        arrows[a].append(b)
    queue = deque(positive)
    while queue:
        a = queue.popleft()
        if a in zero:
            return False
        for b in arrows[a]:
            if b not in positive:
                positive.add(b)
                queue.append(b)
    return True


def solve(inputs, prover_cost, receiver_cost, transfer_cost, *, outputs=(), private=(), force_prover=(),
          force_receiver=(), recompute=False):
    """Every listed operation is realized at least once. IDs are topological. None forbids an action.

    A private input cannot be produced by the receiver. Its tariff governs whether it may be supplied.
    An output is needed by a final external receiver. sent is the unique used boundary, including
    values whose tariff is zero because the receiver already possesses them. Add genuine public
    constants as dependency-free nodes, or preprocess them into the operation costs.
    """
    return _solve(inputs, prover_cost, receiver_cost, transfer_cost, None, outputs, (), private, force_prover,
                  force_receiver, recompute)


def solve_bidirectional(inputs, prover_cost, receiver_cost, transfer_cost, input_cost, *, outputs=(),
                        producer_outputs=(), private=(), force_prover=(), force_receiver=(), recompute=False):
    """Allow the prover to use independently rederived receiver-side values as checked input advice.

    input_cost charges each such distinct value once. None forbids a reverse boundary for that value.
    The source argument must bind its incoming values, the receiver must independently derive them,
    and the underlying native graph must remain acyclic.
    """
    return _solve(inputs, prover_cost, receiver_cost, transfer_cost, input_cost, outputs, producer_outputs, private,
                  force_prover, force_receiver, recompute)


def _solve(inputs, prover_cost, receiver_cost, transfer_cost, input_cost, outputs, producer_outputs, private,
           force_prover, force_receiver, recompute):
    n = len(inputs)
    require(len(prover_cost) == len(receiver_cost) == len(transfer_cost) == n
            and type(recompute) is bool, "inconsistent native placement arrays")
    reverse = [None] * n if input_cost is None else input_cost
    require(len(reverse) == n, "incorrect reverse native tariffs")
    for vector in (prover_cost, receiver_cost, transfer_cost, reverse):
        require(all(x is None or type(x) is int and x >= 0 for x in vector), "invalid native tariff")
    outputs, private, force_prover, force_receiver = map(frozenset, (outputs, private, force_prover, force_receiver))
    producer_outputs = frozenset(producer_outputs)
    require(all(type(i) is int and 0 <= i < n for i in outputs | producer_outputs | private | force_prover | force_receiver),
            "unknown constrained native expression")
    children = [[] for _ in range(n)]
    for v, args in enumerate(inputs):
        for u in dict.fromkeys(args):
            require(type(u) is int and 0 <= u < v, "operand is not an earlier native expression ID")
            children[u].append(v)
    model = SparseClosure()
    if recompute:
        x = [model.node(p or 0) for p in prover_cost]
        y = [model.node(-(c or 0)) for c in receiver_cost]
        # x = prover executes; y = receiver does not execute. An operation may run on both sides.
        model.arcs.extend(zip(y, x))
    else:
        x = [model.node((p or 0) - (c or 0)) for p, c in zip(prover_cost, receiver_cost, strict=True)]
        y = x
    constant = sum(v for v in receiver_cost if v is not None)
    for v, successors in enumerate(children):
        back = reverse[v]
        if v in producer_outputs:
            if back is None:
                model.fixed.append((x[v], True))
            else:
                constant += back
                model.costs[x[v]] -= back
        elif back is None:
            model.arcs.extend((x[w], x[v]) for w in successors)
        elif back and successors:
            # Charge t * (OR(x_v, x_w...) - x_v) for this imported value.
            active = model.node(back)
            model.arcs.append((x[v], active))
            model.arcs.extend((x[w], active) for w in successors)
            model.costs[x[v]] -= back
        if prover_cost[v] is None:
            model.fixed.append((x[v], False))
        if receiver_cost[v] is None:
            model.fixed.append((y[v], True))
        price = transfer_cost[v]
        if v in outputs:
            if price is None:
                model.fixed.append((y[v], False))
            else:
                model.costs[y[v]] += price
        elif price is None:
            model.arcs.extend((y[v], y[w]) for w in successors)
        elif price and successors:
            model.costs[y[v]] += price
            if not recompute and back is None and len(successors) == 1:
                # Closure already ensures a prover-side successor has this producer-side operand.
                model.costs[y[successors[0]]] -= price
            else:
                refund = model.node(-price)
                model.arcs.append((refund, y[v]))
                model.arcs.extend((refund, y[w]) for w in successors)
    model.fixed.extend((x[v], True) for v in private | force_prover)
    model.fixed.extend((y[v], True) for v in private)
    model.fixed.extend((y[v], False) for v in force_receiver)
    if not _compatible(model):
        return None
    divisor = gcd(*model.costs) or 1
    if divisor > 1:
        score, chosen = model.solve((), costs=[v // divisor for v in model.costs])
        score *= divisor
    else:
        score, chosen = model.solve(())
    produced = frozenset(v for v in range(n) if chosen[x[v]])
    evaluated = frozenset(v for v in range(n) if not chosen[y[v]])
    sent = frozenset(v for v in produced - evaluated if v in outputs or any(w in evaluated for w in children[v]))
    received = frozenset(v for v in evaluated - produced
                         if v in producer_outputs or any(w in produced for w in children[v]))
    p = sum(prover_cost[v] for v in produced)
    c = sum(receiver_cost[v] for v in evaluated)
    t = sum(transfer_cost[v] for v in sent)
    incoming = sum(reverse[v] for v in received)
    require(p + c + t + incoming == score + constant,
            "unreconstructed charge on native minimum cut")
    return Placement(p + c + t + incoming, produced, evaluated, sent, p, c, t, received, incoming)
