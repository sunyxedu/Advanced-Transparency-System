"""Integer certificate of the simultaneous adaptive-trace bound for one-draw local buffers."""

from dataclasses import dataclass

from packed_digit_runs import require


def ceil_log2(x):
    require(type(x) is int and x > 0, "invalid positive integer")
    return (x-1).bit_length()


@dataclass(frozen=True, slots=True)
class Budget:
    depth: int
    slack_bits: int
    max_bad_epochs: int
    all_input_cap: int


def budget(width, digit_bits, group, tag_bits, inputs, failure_bits):
    require(type(inputs) is int and inputs >= 1 and 0 < digit_bits <= width and 1 << digit_bits <= group
            and group*(tag_bits+1) <= width and tag_bits >= 3*ceil_log2(group)+1
            and type(failure_bits) is int and failure_bits >= 0, "invalid uniform profile")
    depth = (width+digit_bits-1)//digit_bits
    cap = inputs*(depth+1)
    slack = tag_bits-ceil_log2(3*(depth+1)*group*(group-1))
    if slack <= 0:
        return Budget(depth, slack, cap, cap)
    bits = (width+1)*inputs+failure_bits+2*ceil_log2(inputs+1)+2
    threshold = (bits+slack-1)//slack
    require(threshold >= inputs, "trace count exceeds binomial estimate")
    return Budget(depth, slack, min(cap, threshold-1), cap)
