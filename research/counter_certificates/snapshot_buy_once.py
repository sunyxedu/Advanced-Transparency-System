"""Ordinary rent/buy threshold for declared nonnegative per-cut cost budgets.

Queries have a separately paid common cost. This class neither obtains nor
authenticates a snapshot. A caller completes a purchase only after the actual
build and certification succeed. Failed work is additional to the 2*min bound.
One serialized session, one fixed price, no eviction or price changes.
"""

from dataclasses import dataclass


def natural(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class Plan:
    sequence: int
    rent: int
    action: str


class BuyOnce:
    def __init__(self, price, word_bits=64):
        if type(word_bits) is not int or not 2 <= word_bits <= 128:
            raise ValueError('finite cost/session word width')
        self.limit = (1 << word_bits)-1
        if not natural(price) or 2*price > self.limit:
            raise ValueError('price outside declared cost budget')
        self.price, self.rented, self.spent = price, 0, 0
        self.failed_work, self.sequence, self.purchases = 0, 0, 0
        self.ready, self.pending = False, None

    def begin(self, rent):
        if (self.pending is not None or self.sequence == self.limit or
                not natural(rent) or rent > self.limit):
            raise ValueError('invalid quote or session state')
        # The subtraction avoids overflowing a finite rented+rent counter.
        action = 'query' if self.ready else 'buy' if rent >= self.price-self.rented else 'rent'
        self.pending = Plan(self.sequence, rent, action)
        return self.pending

    def finish(self, plan, accepted=True, failed_work=0):
        if (plan is not self.pending or type(plan) is not Plan or
                type(accepted) is not bool or not natural(failed_work) or
                (accepted and failed_work) or failed_work > self.limit-self.failed_work):
            raise ValueError('invalid completion')
        if accepted:
            if plan.action == 'buy':
                self.ready = True
                self.purchases += 1
                self.spent += self.price
            elif plan.action == 'rent':
                self.rented += plan.rent
                self.spent += plan.rent
        else:
            self.failed_work += failed_work
        self.sequence += 1
        self.pending = None
