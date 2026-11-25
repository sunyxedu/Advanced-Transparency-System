"""Check native publication, history windows and the two bounded-run hard families."""

from collections import Counter
from hashlib import sha256
from random import Random

from check_ordered_catalog_splice import three_runs,two_names
import catalog_output_conditioned as raw_flat
from external_prefix_caps import decode,encode
import full_avl_catalog_control as flat
import grouped_catalog_frontier as frontier
from grouped_catalog_control import Grouped,query_packet,read_query,verify_grouped
from ordered_catalog_receipt import digest,query_packet as flat_query,verify_query as flat_read
from ordered_catalog_splice import leaf


def rejected(fn):
    try:
        fn()
    except (ValueError,TypeError,IndexError):
        return
    raise AssertionError('incorrect native history accepted')


def checked_tree(t):
    if t.head.n==1:
        return [t.head.lo]
    a,b=checked_tree(t.left),checked_tree(t.right)
    assert abs(t.left.head.height-t.right.head.height)<=1 and a[-1]<b[0]
    assert t.head.n==len(a)+len(b)
    return a+b


def family(keys,dates):
    rows=[leaf(k,i,sha256(i.to_bytes(8,'big')).digest()) for i,k in enumerate(keys)]
    report={}
    for mode in ('avl-split','avl-runs','avl','median'):
        grouped=mode in ('avl','median')
        archive=Grouped(mode) if grouped else None
        roots,pins,at,stats=[],[],0,Counter()
        histories=[]
        for end in dates:
            incoming=rows[at:end]
            if grouped:
                roots,packet,work=archive.publish(roots,incoming)
                claim=[digest(p.tree) for p in roots]
                updated,verification=verify_grouped(at,pins,incoming,packet,mode=mode,claimed=claim)
                assert all(work[k]==v for k,v in verification.items() if not k.endswith('_evaluated'))
                if packet:
                    tag,cut,heads=decode(packet)
                    if heads:
                        rejected(lambda:verify_grouped(at,pins,incoming,encode([tag,cut,heads[:-1]]),mode=mode,claimed=claim))
                        corrupt=heads[0][:-1]+bytes([heads[0][-1]^1])
                        rejected(lambda:verify_grouped(at,pins,incoming,encode([tag,cut,[corrupt,*heads[1:]]]),mode=mode,claimed=claim))
                trees=[p.tree for p in roots]
            else:
                roots,packet,work=flat.publish(roots,incoming,mode)
                claim=[digest(p) for p in roots]
                updated,count=flat.verify(at,pins,incoming,packet,mode,claimed=claim)
                assert count==work['joins']
                trees=roots
            assert claim==updated
            for tree in trees:
                coords=checked_tree(tree)
                assert coords==sorted(coords)
            histories.append((end,trees,claim))
            stats.update(work)
            stats['epoch_evidence_bytes']+=len(packet)
            at,pins=end,updated
        for end,trees,claim in reversed(histories):
            for key in (keys[0],keys[end-1],b'missing'):
                for a,b in [(0,end),(end//3,2*end//3),(end,end)]:
                    for last in (False,True):
                        if grouped:
                            proof=query_packet(trees,key,a,b,latest=last,posting_at=lambda v:archive.posts[v.head.body])
                            result=read_query(claim,key,a,b,proof,latest=last)
                        else:
                            proof=flat_query(trees,key,a,b,latest=last)
                            result=flat_read(claim,key,a,b,proof,latest=last)
                        expect=[(i,rows[i].head.body) for i in range(a,b) if keys[i]==key]
                        exact=expect[-1:] if last else expect
                        assert result==exact
                        hs=tuple(v for _,v in exact)
                        if grouped:
                            for outside in (False,True):
                                light=frontier.query(trees,key,a,b,latest=last,posting_at=lambda v:archive.posts[v.head.body],external_atoms=outside)
                                assert frontier.read(claim,key,a,b,light,latest=last,raw_digests=hs if outside else None)==exact
                                if outside and hs:
                                    rejected(lambda: frontier.read(claim,key,a,b,light,latest=last,raw_digests=(bytes(32),*hs[1:])))
                        else:
                            light=raw_flat.query(trees,key,a,b,exact[0][0] if last and exact else None,hs)
                            assert raw_flat.read(claim,key,a,b,light,latest=last,raw_digests=hs)==exact
                        stats['historical_answers']+=1
        report[mode]=dict(stats)
    return report


if __name__=='__main__':
    rng=Random(98271)
    for k in (two_names(8)[0],three_runs(8),[bytes([rng.randrange(41)]) for _ in range(256)]):
        result=family(k,[1,7,27,63,66,130,256])
        print(len(set(k)),result['avl'].get('posting_joins',0),result['avl']['directory_joins'],result['avl']['historical_answers'])
