"""Public query addresses for the streamed RS table; no proof verification."""

from .counted_history import require


def locate(engine, kind, index, position):
    """Map a row/column restriction position to an input/proof field element.

    Each oracle retains its own commitment and canonical field encoding.
    Address calculation does not authenticate either value or the restriction.
    """
    require(kind in ('row', 'column'), 'RS restriction kind')
    width = engine.width
    index_limit = engine.row_count if kind == 'row' else 4 * width
    position_limit = 8 * width if kind == 'row' else engine.row_count
    require(type(index) is int and 0 <= index < index_limit, 'RS restriction index')
    require(type(position) is int and 0 <= position < position_limit,
            'RS restriction position')
    row, offset = (index, position) if kind == 'row' else (position, index)
    input_coset = row if row < 4 else 4
    if offset >> engine.low == input_coset:
        return 'input', (row << engine.low) + (offset & (width - 1))
    skipped = width if offset >= (input_coset + 1) * width else 0
    return 'proof', 7 * row * width + offset - skipped
