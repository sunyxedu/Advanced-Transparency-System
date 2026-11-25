"""Exact maximum native RFC inclusion and consistency cost over every raw coordinate of every issued date."""

from array import array
from packed_digit_runs import require


class Prices:
    def __init__(self,plan,kept,records,metric):
        require(metric in ("hashes","sha_blocks","extra_raw_bytes"),"unsupported raw work tariff")
        require(all(i==p for i,p in enumerate(plan.canon)),"distinct source coordinates required for additive exact query costs")
        self.plan=plan
        restore=array("q");include=array("q");known=array("q");unknown=array("q")
        free=plan.pin_ids|set(kept)
        for i in range(len(plan.canon)):
            children=plan.operands(i)
            if not children:
                n=len(records[plan._first[i]])
                value=1 if metric=="hashes" else (n+10+63)//64 if metric=="sha_blocks" else n
                restore.append(0 if i in free else value)
                include.append(0);known.append(-1);unknown.append(-1)
                continue
            a,b=children;ca,cb=restore[a],restore[b]
            value=1 if metric=="hashes" else 2 if metric=="sha_blocks" else 0
            restore.append(0 if i in free else value+ca+cb)
            include.append(max(include[a]+cb,include[b]+ca))
            right=ca+unknown[b] if unknown[b]>=0 else -1
            known.append(max(cb+max(0,known[a]),right))
            unknown.append(max(cb+max(ca,unknown[a]),right))
        self.restore,self.include,self.known,self.unknown=restore,include,known,unknown

    def inclusion_worst(self,i):
        n=self.plan.root_ids[i];offset=0;price=self.include[n]
        while self.plan.span_size(n)>1:
            a,b=self.plan.operands(n)
            if self.include[a]+self.restore[b]>=self.include[b]+self.restore[a]:n=a
            else:offset+=self.plan.span_size(a);n=b
        return price,offset

    def consistency_worst(self,i):
        v=self.plan.root_ids[i];value=max(0,self.known[v])
        if value==0:return 0,0
        known=True;offset=0
        while self.plan.span_size(v)>1:
            a,b=self.plan.operands(v);costs=self.known if known else self.unknown
            equality=0 if known else self.restore[a]
            go_left=self.restore[b]+max(equality,costs[a])
            go_right=self.restore[a]+self.unknown[b] if self.unknown[b]>=0 else -1
            if go_right>go_left:
                offset+=self.plan.span_size(a);v=b;known=False
            elif equality>=costs[a]:
                return value,offset+self.plan.span_size(a)
            else:v=a
        raise ValueError("invalid maximizing original consistency predecessor")
