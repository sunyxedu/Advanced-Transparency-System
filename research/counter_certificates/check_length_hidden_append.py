"""Compare an uncounted old-head transition against every actual canonical prefix in small cases."""

from ct_cold_disclosure import TreeHash
from length_hidden_append import make,read
from posting_append_controls import count_proof,known_count_proof,position_proofs,read_control,read_known
from rank_page_cover import Directory
from vindex_history import leaf


def check():
    positions=[3*i+7 for i in range(1300)]
    data=Directory(TreeHash,True)
    for p in positions:
        data.append_leaf(leaf(p))
    count=wrong=0
    for n in range(401):
        for k in sorted({0,1,2,3,4,7,15,16,17,31,32,63,64,127,n,2*n+1}):
            cut=data.at(n)
            old=cut.root if n else None
            w=make(cut,positions[:n],k)
            new=positions[n:n+k]
            result=read(old,0,positions[n],positions[n+k],new,w)
            assert result==(data.at(n+k).root if n+k else None)
            if k<=4 or n<=12:
                assert result==read_known(old,0,positions[n],positions[n+k],new,known_count_proof(cut),n)
                if n and k:
                    options=(count_proof(cut,positions),*position_proofs(cut,positions,0,positions[n]))
                    assert all(result==read_control(old,0,positions[n],positions[n+k],new,p) for p in options)
            count+=1
            if w and (k==1 or n<12):
                bad=bytearray(w)
                bad[-1]^=1
                try:
                    read(old,0,positions[n],positions[n+k],new,bytes(bad))
                except ValueError:
                    wrong+=1
                else:
                    raise AssertionError('accepted changed old shape material')
    # A concatenation under an arbitrary new root can still be noncanonical.
    old=data.at(3)
    z=positions[3]
    assert TreeHash.join(old.root,leaf(z))!=read(old.root,0,z,z+1,[z],make(old,positions[:3],1))
    print(count,'canonical appends;',wrong,'changed old proofs rejected')


if __name__=='__main__':
    check()
