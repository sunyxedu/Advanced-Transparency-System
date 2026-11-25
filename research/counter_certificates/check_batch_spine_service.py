"""Exercise simultaneous names, empty releases, genuine posting guards, old raw products and joint cuts."""

from copy import deepcopy
from random import Random

import batch_spine_joint as joint
from batch_spine_hashes import Head,NIL
from batch_spine_service import Archive,read_records
from backward_radix_frame import Publisher
from check_backward_radix_frame import refuses
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from rank_page_cover import Directory


def main():
    rng=Random(201247)
    names=[b"",b"k",b"k\0",b"k."]+[bytes((x,)) for x in range(1,50)]
    windows=mixed=rejected=0
    for profile in (1,2,64):
        new=Archive(profile);old=Publisher(profile)
        answers={};rows=[];raw=Directory(TreeHash,True)
        for e in range(22):
            knt=rng.randrange(8)
            groups={}
            for _ in range(knt):
                p=len(rows);v=f"body-{p}".encode()
                rows.append(v);raw.append_leaf(TreeHash.leaf(v))
                for k in rng.sample(names,rng.randrange(7)):
                    groups.setdefault(k,[]).append(p)
                    answers.setdefault(k,[]).append(p)
            n=len(rows)
            head=new.publish(n,groups)
            old.publish(n,groups)
            for s,slot in new.current.items():assert old.current[s]==slot
            for epoch in {0,e+1,rng.randrange(e+2)}:
                n0=new.ends[epoch];cut=raw.at(n0);h=new.history.heads[epoch]
                qs=sorted(set(rng.sample(names,10)+[b'never',b'z'] ))
                packet=decode(encode(joint.make(new,epoch,qs)))
                actual=joint.read(h,qs,packet)
                paid=joint.posting_fields(packet,qs)
                assert joint.posting_fields(paid,qs,actual)==packet
                for k in qs:
                    has=any(p<n0 for p in answers.get(k,[]))
                    assert (actual[k] is not None)==has
                mixed+=len(qs)
                for i in (1,2,3):
                    bad=deepcopy(packet);bad[i]+=b"x"
                    refuses(joint.read,h,qs,bad);rejected+=1
                fake=Head(h.epoch,h.slots,h.profile,NIL)
                refuses(joint.read,fake,qs,packet);rejected+=1
                for k in rng.sample(qs,3):
                    for a,b,latest in ((0,n0,False),(n0//2,n0,True),(n0,n0,False)):
                        material=decode(encode(new.records(epoch,k,a,b,latest,cut,rows)))
                        given=read_records(h,n0,cut.root,k,a,b,latest,material)
                        exp=[(p,rows[p]) for p in answers.get(k,[]) if a<=p<b]
                        assert given==(exp[-1:] if latest else exp)
                        if given:
                            corrupt=deepcopy(material);corrupt[1][0]+=b"!"
                            refuses(read_records,h,n0,cut.root,k,a,b,latest,corrupt)
                            rejected+=1
                        windows+=1
    print(mixed,"old joint names,",windows,"original source windows,",rejected,"mutations rejected")


if __name__=="__main__":main()
