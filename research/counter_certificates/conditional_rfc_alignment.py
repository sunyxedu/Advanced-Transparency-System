"""Share every genuinely common original posting subtree across conditionals with different prefix counts."""

from packed_digit_runs import require
import nested_postings as posts
import rfc_source_batch as rfc


def common_suffix(frontiers,suffix):
    """Inputs are authenticated counts/standard native peak refs and a pointed chronological suffix of NPatom refs."""
    n=len(suffix);lengths={sum(w for w,v in row) for row in frontiers};tables=[];coverage=[];possible=1
    # Perfect tiles that occur in at least one canonical terminal tree are downward closed.
    leaf=list(suffix);tables.append(leaf)
    for v in leaf:require(v.count==1,'expected actual position-bound source atoms')
    require(all(a.last<b.first for a,b in zip(leaf,leaf[1:])),'suffix is not a monotone original history')
    while 2*possible<=n:
        width=2*possible;previous=tables[-1];addresses={(-r)%width for r in lengths};nodes={}
        for first in addresses:
            for at in range(first,n-width+1,width):nodes[at]=posts.join(previous[at],previous[at+possible])
        tables.append(nodes);coverage.append((width,len(addresses),len(nodes)));possible=width
    outputs=[];rejoin=0;shared=set()
    for prefix in frontiers:
        peaks=list(prefix);r=sum(w for w,v in peaks)
        require([w for w,_ in peaks]==[1<<j for j in reversed(range(r.bit_length())) if r>>j&1]
                and all(v.count==w for w,v in peaks),'wrong original prefix forest')
        require(all(a.last<b.first for (_,a),(_,b) in zip(peaks,peaks[1:])),'overlapping prefix blocks')
        if peaks and suffix:require(peaks[-1][1].last<suffix[0].first,'conditionals do not share this later suffix')
        idx=0
        for width in rfc.aligned_widths(r,r+n):
            value=tables[width.bit_length()-1][idx];idx+=width
            while peaks and peaks[-1][0]==width:
                _,left=peaks.pop();value=posts.join(left,value);rejoin+=1;shared.add(value);width*=2
            peaks.append((width,value))
        require(idx==n,'incomplete original suffix');root=None
        for width,left in reversed(peaks):
            if root is None:root=left
            else:root=posts.join(left,root);rejoin+=1;shared.add(root)
        outputs.append(root)
    return outputs,dict(suffix_atoms=n,perfect_joins=sum(len(level) for level in tables[1:]),levels=coverage,
                        prefix_tail_and_ragged_calls=rejoin,distinct_prefix_tail_and_ragged=len(shared))
