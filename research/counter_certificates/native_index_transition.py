"""Verify a whole native VIndex map update using only its old root and checked mapper outputs."""

from collections import defaultdict

from length_hidden_append import check_suffix,shape_pair
from optimal_posting_guards import pair as guard_pair
from packed_digit_runs import require
from posting_append_controls import control_pair
from universal_posting_append import decode as reusable
from vindex_batch_map import apply
from vindex_external_audit import valid_name
from vindex_history import uint


def group(first,mapped):
    occurrences=defaultdict(list)
    for p,names in enumerate(mapped,first):
        for name in set(names):
            require(valid_name(name),'invalid native key emitted by the approved mapper')
            occurrences[name].append(p)
    return occurrences


def transition(old_root,start,old_end,new_end,occurrences,witnesses,map_cut):
    """The caller supplies outputs of the approved mapping of the authenticated raw interval."""
    require(all(uint(v) for v in (start,old_end,new_end)) and start<=old_end<=new_end,
            'invalid original raw interval for the indexed changes')
    require(len(occurrences)==len(witnesses),'wrong count of affected native values')
    updates=[]
    for key,proof in zip(sorted(occurrences),witnesses,strict=True):
        values=check_suffix(None,start,old_end,new_end,occurrences[key],proof)
        require(values and valid_name(key),'unused posting proof or malformed touched key')
        if not proof or proof[:4] in (b'LHA1',b'LHA2'):
            old,new=shape_pair(start,old_end,values,proof)
        elif proof[:4]==b'UPA1':
            opening=reusable(start,old_end,proof)
            old=opening.old_root
            new=opening.roots(new_end,values,[len(values)])[0]
        elif proof[:4] in (b'GCT1',b'GSH1',b'NCT1',b'NSH1'):
            old,new=guard_pair(start,old_end,values,proof)
        else:
            old,new=control_pair(start,old_end,values,proof)
        updates.append((key,old,new))
    return apply(old_root,updates,map_cut)
