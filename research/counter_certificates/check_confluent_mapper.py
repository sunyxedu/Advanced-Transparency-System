"""Compare conditional lookup/merge certificates with direct stateful execution and exact native shifted posting roots."""

from hashlib import sha256
from pathlib import Path
import json
from random import Random

import conditional_rfc_alignment as aligned
import confluent_mapper_block as cb
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import nested_postings as posts


ROOT=Path('tmp/confluent-mapper-2026-11-23')


def rejected(fn):
    try:fn()
    except ValueError:return True
    raise AssertionError('accepted unrelated raw, source, context or posting data')


def test():
    rng=Random(61411);checks=transitions=0
    for j in range(27):
        n=rng.randrange(1,14);s=rng.randrange(1,9);rows=[b'original-'+bytes([i]) for i in range(n)];alphabet=[b'one',b'two',b'three'];states=[bytes([i]) for i in range(s)]
        table=[[ (rng.choice(states),[k for k in alphabet if rng.randrange(3)==0]) for v in states] for _ in rows]
        def one(v,i,raw):assert raw==rows[i];return table[i][v[0]]
        key=sha256(bytes([j])).digest();selected=rng.sample(states,rng.randrange(1,s+1));mid=rng.randrange(n+1)
        strong,metrics,peaks=cb.compile_rows(key,rows,selected,one)
        left,_,lp=cb.compile_rows(key,rows[:mid],selected,one)
        right,_,_=cb.compile_rows(key,rows[mid:],states,one,start=mid,prior=lp,raw_before=left.raw_after)
        l,r,reference=cb.Archive(left),cb.Archive(right),cb.Archive(strong);com=cb.compose(left,right)
        assert com.canonical()==strong.canonical() and cb.join_licensed(l.header,cb.encode_recipe(left),r.header,cb.encode_recipe(right)).header==reference.header
        rejected(lambda:cb.join_licensed(l.header,cb.encode_recipe(left)+b'x',r.header,cb.encode_recipe(right)))
        if set(left.sinks) and s>1:
            skip=next(iter(left.sinks));bad,_,_=cb.compile_rows(key,rows[mid:],[v for v in states if v!=skip],one,start=mid,prior=lp,raw_before=left.raw_after)
            rejected(lambda:cb.compose(left,bad))
        for state in selected:
            v=state;labels=[];middle=state
            for i,raw in enumerate(rows):
                v,out=one(v,i,raw);labels.append(out)
                if i+1==mid:middle=v
            expected=v
            for k in [*alphabet,b'globally-absent']:
                for lo in range(n+1):
                    for hi in range(lo,n+1):
                        for last in (False,True):
                            proof=reference.proof(state,k,lo,hi,last,rows.__getitem__)
                            got,exit_state=cb.verify(reference.header,state,k,lo,hi,last,proof)
                            gold=tuple((i,rows[i]) for i in range(lo,hi) if k in labels[i]);gold=gold[-1:] if last else gold
                            assert got==gold and exit_state==expected;checks+=1
                            if lo+hi==n:
                                pair=[l.proof(state,k,min(mid,lo),min(mid,hi),last,rows.__getitem__),r.proof(middle,k,max(mid,lo),max(mid,hi),last,rows.__getitem__)]
                                assert cb.verify_sequence([l.header,r.header],state,k,lo,hi,last,pair)==(gold,expected)
                                optimal=cb.prove_sequence([l,r],state,k,lo,hi,last,rows.__getitem__)
                                assert cb.verify_parts([l.header,r.header],state,k,lo,hi,last,optimal)==(gold,expected)
                                if last and gold:
                                    wrong=caps.decode(caps.encode(optimal));wrong[1]=-1
                                    rejected(lambda:cb.verify_parts([l.header,r.header],state,k,lo,hi,last,wrong))
                            if got and (lo+hi)%7==0:
                                bad=caps.decode(proof);bad[3][0][1]+=b'x';rejected(lambda:cb.verify(reference.header,state,k,lo,hi,last,caps.encode(bad)))
        transitions+=metrics['transition_calls'];assert len(strong.groups)<=2*len(selected)-1
    return dict(cases=27,conditional_windows=checks,original_transition_calls=transitions)


def native_ref(atoms,seen):
    peaks=[]
    def join(a,b):
        k=(a,b);v=seen.get(k)
        if v is None:v=posts.join(a,b);seen[k]=v
        return v
    for i,v in enumerate(atoms):posts.carry(i,peaks,v,join)
    return posts.fold(peaks,join)


def residue_oracle():
    rng=Random(8291);tested=0
    for length in range(13):
        for _ in range(10):
            prefix_rows=[];forests=[];R=[rng.randrange(11) for _ in range(rng.randrange(1,6))]
            suffix=[posts.atom(30+i,TreeHash.leaf(bytes([i]))) for i in range(length)]
            for s,r in enumerate(R):
                raw=[posts.atom(p,TreeHash.leaf(bytes([s,p]))) for p in sorted(rng.sample(range(30),r))]
                prefix_rows.append(raw);peaks=[]
                for j,v in enumerate(raw):posts.carry(j,peaks,v,posts.join)
                forests.append(list(zip([1<<i for i in reversed(range(r.bit_length())) if r>>i&1],peaks,strict=True)))
            values,cost=aligned.common_suffix(forests,suffix)
            assert values==[native_ref([*v,*suffix],{}) for v in prefix_rows]
            for size,residues,count in cost['levels']:
                wanted=sum(any((r+i)%size==0 for r in R) for i in range(length-size+1))
                assert residues==len({r%size for r in R}) and count==wanted
            tested+=1
    return tested


def family(A):
    L=A*A;rows=[b'P'+i.to_bytes(3,'big') for i in range(A)]+[b'S'+j.to_bytes(3,'big') for j in range(L)]
    states=[i.to_bytes(2,'big') for i in range(A)];key=b'original-output';policy=sha256(b'conditional-countdown-v1').digest()
    def step(s,i,body):
        r=int.from_bytes(s,'big')
        if body[:1]==b'P':return states[max(0,r-1)],(key,) if r else ()
        return states[0],(key,)
    value,charges,_=cb.compile_rows(policy,rows,states,step);archive=cb.Archive(value)
    assert charges['transition_calls']==A*(A+1)//2+L and len(archive.events)==A*(A-1)//2+L
    atoms=[posts.atom(i,TreeHash.leaf(raw)) for i,raw in enumerate(rows)];prs=[];native={};prefix=[]
    for r in range(A):
        prs.append(list(zip([1<<j for j in reversed(range(r.bit_length())) if r>>j&1],prefix,strict=True)))
        posts.carry(r,prefix,atoms[r],posts.join)
    original,work=aligned.common_suffix(prs,atoms[A:]);expected=[native_ref([*atoms[:r],*atoms[A:]],native) for r in range(A)]
    assert original==expected and len(set(original))==A
    lower=sum(L-(1<<j)+1 for j in range(1,A.bit_length()))
    assert work['perfect_joins']>=lower and len(native)>=work['perfect_joins']
    rng=Random(A);n=len(rows);tested=0
    for state in states:
        r=int.from_bytes(state,'big')
        for _ in range(5):
            lo=rng.randrange(n);hi=rng.randrange(lo,min(n,lo+30)+1)
            for last in (False,True):
                got,exit_state=cb.verify(archive.header,state,key,lo,hi,last,archive.proof(state,key,lo,hi,last,rows.__getitem__))
                ref=tuple((i,rows[i]) for i in range(lo,hi) if i<r or i>=A)
                assert got==(ref[-1:] if last else ref) and exit_state==states[0];tested+=1
    # Native RFC tree with f leaves: f leaves hash independently, f-1 internal hashes; raw hashing is separate.
    f=len(archive.cuts.rows);d=len(archive.keys.rows)
    blocks=lambda size:(size+9+63)//64
    chain_blocks=sum(blocks(8+len(caps.encode((key,p,h,tail)))) for _,l,r,p,h,tail in archive.events)
    table_blocks=sum(sum(blocks(1+len(table.tag)+len(caps.encode(row))) for row in table.rows)+2*max(0,len(table.rows)-1)
                     for table in (archive.context,archive.cuts,archive.keys))
    recipe_bytes=len(cb.encode_recipe(value));recipe_blocks=blocks(8+recipe_bytes)
    common_blocks=sum(blocks(1+len(row)) for row in rows)+2*(len(rows)-1)
    return dict(entries=A,common_suffix=L,expanded_occurrence_count=A*L+A*(A-1)//2,
                conditional_rows=f,record_sha_blocks_common_to_both=common_blocks,conditional_successor_compressions=chain_blocks,
                conditional_tables_compressions=table_blocks,conditional_recipe_bytes=recipe_bytes,conditional_recipe_compressions=recipe_blocks,
                conditional_compressions_including_recipe=chain_blocks+table_blocks+recipe_blocks,
                native_direct_unique_compressions=(A-1+L)+3*len(native),conditional_index_digest_calls=(2*A-1)+(2*f-1)+(2*d-1)+len(archive.events),
                exact_rfc_unique_posting_joins=len(native),proved_suffix_join_lower=lower,materialized_perfect_suffix_joins=work['perfect_joins'],
                remaining_native_join_calls=work['prefix_tail_and_ragged_calls'],residue_counts=work['levels'],conditional_windows=tested,**charges)


if __name__=='__main__':
    summary=dict(oracle=test(),alignment_oracles=residue_oracle(),alignment=[family(n) for n in (2,4,8,16,32,64)])
    ROOT.mkdir(exist_ok=True,parents=True);(ROOT/'core.json').write_text(json.dumps(summary,indent=2)+'\n');print(summary['oracle']);print(summary['alignment'][-1])
