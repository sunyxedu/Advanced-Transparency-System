"""Exact worst-case shared Merkle verification cost, minimized over full binary trees."""

from dataclasses import dataclass


def minimax_internal_hashes(leaves, selected):
    """Count internal hashes. The unopened sibling count is this value plus one minus selected."""
    if type(leaves) is not int or type(selected) is not int or not 1 <= selected <= leaves:
        raise ValueError("expected a nonempty selection of existing leaves")
    # The forward difference of k*j + floor((n-1)/2**j) first becomes nonnegative
    # when floor((n-1)/2**j) <= 2*k.
    height = ((leaves - 1) // (2 * selected + 1)).bit_length()
    return selected * height + ((leaves - 1) >> height)


@dataclass(frozen=True)
class PeakBatchWitness:
    extra: int
    batch: int
    worst_internal: int
    optimal_internal: int


def peak_batch_witness(tree):
    """Find the largest batch overhead and one attaining batch size for ordered maximal RFC peaks."""
    if tree is None or tree.start != 0 or tree.size < 1:
        raise ValueError("expected a nonempty original prefix")
    todo = [(tree,0)]
    previous = tree.size + 1
    turns, critical = -1, 0
    while todo:
        node, left_turns = todo.pop()
        if node.left is None:
            width = node.size
            if node.right is not None or not 0 < width < previous or width & (width-1):
                raise ValueError("expected decreasing maximal perfect peaks")
            if left_turns > turns:
                turns, critical = left_turns, width.bit_length()-1
            previous = width
        else:
            a,b = node.left,node.right
            if (b is None or min(a.size,b.size) <= 0 or a.start != node.start or
                    b.start != a.start+a.size or a.size+b.size != node.size):
                raise ValueError("invalid bracketed original interval")
            todo.extend(((b,left_turns),(a,left_turns+1)))
    if turns <= 1:
        cost = minimax_internal_hashes(tree.size,1)
        return PeakBatchWitness(0,1,cost,cost)

    # The difference of the two cut counts is the number of positive slopes above critical.
    todo = [(tree,False)]
    cuts = []
    while todo:
        node, combine = todo.pop()
        if node.left is None:
            height = node.size.bit_length()-1
            cuts.append((height,1 << max(0,height-critical),1 << max(0,height-critical-1)))
        elif combine:
            hb, b, b_next = cuts.pop()
            ha, a, a_next = cuts.pop()
            height = max(ha,hb)+1
            cuts.append((height,a+b if height>critical else 1,
                         a_next+b_next if height>critical+1 else 1))
        else:
            todo.extend(((node,True),(node.right,False),(node.left,False)))
    _, count, next_count = cuts.pop()
    batch = count-next_count
    worst = batch*critical+count-1
    best = minimax_internal_hashes(tree.size,batch)
    if worst-best != turns-1:
        raise AssertionError("peak cut and left-depth witnesses disagree")
    return PeakBatchWitness(worst-best,batch,worst,best)
