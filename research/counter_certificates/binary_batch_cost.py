"""Exact worst-case shared Merkle verification cost, minimized over full binary trees."""


def minimax_internal_hashes(leaves, selected):
    """Count internal hashes. The unopened sibling count is this value plus one minus selected."""
    if type(leaves) is not int or type(selected) is not int or not 1 <= selected <= leaves:
        raise ValueError("expected a nonempty selection of existing leaves")
    # The forward difference of k*j + floor((n-1)/2**j) first becomes nonnegative
    # when floor((n-1)/2**j) <= 2*k.
    height = ((leaves - 1) // (2 * selected + 1)).bit_length()
    return selected * height + ((leaves - 1) >> height)
