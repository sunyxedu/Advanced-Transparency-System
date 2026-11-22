"""Check the ordinary BI replay frontier against the original native proof archive and held roots."""

from hashlib import sha256

import nested_postings as hist
import nested_terminal as term
from packed_digit_runs import require


def typed_roots(n=2048):
    full=term.Archive()
    compact=term.Frontier()
    pos=0
    for i in range(n):
        group=hist.Group()
        for _ in range(1+(i%5)):
            group.append(hist.Node.single(pos,sha256(pos.to_bytes(8,'big')).digest()))
            pos+=2
        node=group.root()
        full.add(node)
        require(compact.append_leaf(node.ref)==full.top.item,'different typed native MMB root')
        meta=compact.accounting()
        require(meta['retained_mountains']==0 and compact.maximum_joins<=5,'incorrect live MMB bounds')
    return dict(groups=n,old_terminal_parts=len(full.nodes)-1,old_occurrences=pos//2,live=meta)


if __name__=='__main__':
    print(typed_roots())
