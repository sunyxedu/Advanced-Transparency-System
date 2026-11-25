"""Detach real CARRY-authorized positive facts from a local test issuer's false merge assertions."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import public
from check_ordered_catalog_source import AREA, HOST, ID, prepare, read_journal
from check_signed_native_hard import raw_sides
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
from fraud_catalogue_claim import PAIR,Scope,judge,message,native_preimage,opening,sha
from fraud_monitor_scan import first_difference,full_cut
from ordered_catalog_receipt import digest,query_packet,verify_query
from ordered_catalog_splice import Head,Node,balanced,leaf,parent
from packed_digit_runs import require
from rank_page_batches import Ed25519


OUT=Path('tmp/fraud-catalogue-2026-11-25')


def authorize(rule,receipt,carry,signed):
    case,image,policy,original_image,old_epoch,new_epoch,old_pin,new_pin,_=rule
    _,trust,_,_,notes=public(case)
    require(image==bytes.fromhex(ID.read_text().strip()) and policy==trust.policy and original_image==trust.raw_image,
            'unapproved original image, policy or ordered view program')
    with TemporaryDirectory() as tmp:
        oc=Path(tmp)/'ordered';oc.write_bytes(receipt)
        journal=verified_journal(HOST,image.hex(),oc)
        if carry is not None:
            raw=Path(tmp)/'carry';raw.write_bytes(carry)
            prior=verified_journal(HOST,original_image.hex(),raw)
            require(journal[72:104]==sha(prior),'different independently verified CPCARRY1')
    views,external=read_journal(journal,trust,signed,notes)
    require(1<=old_epoch and new_epoch==old_epoch+1 and new_epoch<=len(views),'wrong genuine release indices')
    a,b=views[old_epoch-1],views[new_epoch-1]
    require(a[0:2]==tuple(old_pin) and b[0:2]==tuple(new_pin),'wrong genuinely held historical raw state')
    n=sum(count for count,_ in b[2])
    identity=sha(encode([b'FC-oc-1',trust.origin,image,policy,original_image,journal[72:104],sha(journal),old_epoch,new_epoch]))
    return Scope(identity,a[0],a[1],tuple(h for _,h in a[2]),b[0],b[1],tuple(h for _,h in b[2]),
                 n,(n-1).bit_length()+1),external


def rejected(fn):
    try:
        fn()
    except (ValueError,TypeError,IndexError):
        return
    raise AssertionError('non-evidence blamed an issuer')


def cherry(root,choose=lambda t:True):
    todo=[(root,())]
    while todo:
        t,path=todo.pop()
        if t.head.n==2 and choose(t):
            return t,path
        if t.head.n>2:
            todo.extend(((t.right,path+(1,)),(t.left,path+(0,))))
    raise ValueError('no matching two-row subtree')


def substitute(root,path,new):
    if not path:
        return new
    side=path[0]
    l=substitute(root.left,path[1:],new) if side==0 else root.left
    r=substitute(root.right,path[1:],new) if side==1 else root.right
    x=root.head
    # The simulated faulty publisher keeps the outer public fields; all links
    # to the changed material still have their genuine byte-level commitments.
    return Node(Head(x.n,x.height,x.lo,x.hi,sha(PAIR+l.head.digest+r.head.digest)),l,r)


def run():
    OUT.mkdir(exist_ok=True,parents=True)
    data=prepare('sabre',464)
    receipt=(AREA/'sabre464'/'receipt').read_bytes()
    carry=data.parent.read_bytes()
    key=Ed25519();pub,secret=key.new_key()
    old,new=5,6
    rule=['sabre',bytes.fromhex(ID.read_text().strip()),data.trust.policy,data.trust.raw_image,old,new,
          [data.dates[old-1],data.tree.at(data.dates[old-1]).root],[data.dates[new-1],data.tree.at(data.dates[new-1]).root],pub]
    scope,signed_size=authorize(rule,receipt,carry,data.signed)
    source=[data.heads[old-1],data.heads[new-1]]
    assert tuple(map(digest,source[0]))==scope.old_peaks and tuple(map(digest,source[1]))==scope.new_peaks
    rows=[leaf(k,p,TreeHash.leaf(body)) for p,(names,body) in enumerate(zip(data.labels,data.raw,strict=True)) for k in set(names)]
    rows.sort(key=lambda v:v.head.lo)
    assert len(rows)==scope.expected_count
    correct=balanced(rows)
    replacement_key=b'!!local-semantic-fault-fixture!!'
    require(all(v.head.lo[0]!=replacement_key for v in rows),'sentinel occurs in genuine source')
    def source_fact(row):
        k,p=row.head.lo
        before=p<scope.old_raw
        peaks=source[0] if before else source[1]
        corpus,_,_=scope.pins(p)
        for j,v in enumerate(peaks):
            q=query_packet([v],k,p,p+1)
            if verify_query([corpus[j]],k,p,p+1,q)==[(p,row.head.body)]:
                return [k,p,j,q]
        raise ValueError('missing input fact')
    def facts(tree,row,material=True):
        k,p=row.head.lo
        _,end,_=scope.pins(p)
        raw=None if not material else [data.raw[p],raw_sides(data.tree.at(end),[p],data.raw)]
        return [*source_fact(row),query_packet([tree],k,p,p+1),raw]
    cases=[]
    def publish(label,root,kind,body,**opts):
        msg=message(scope,root,**opts);sig=key.sign(secret,msg);evidence=encode([kind,body]);verdict=judge(pub,scope,msg,sig,evidence)
        cases.append([label,msg,sig,evidence,verdict])
        return msg,sig
    # Use a real previously accepted row and a real newly sourced occurrence.
    for name,inside in [('old',True),('fresh',False)]:
        at=next(i for i,row in enumerate(rows) if (row.head.lo[1]<scope.old_raw)==inside)
        true=rows[at];k,p=true.head.lo
        false=leaf(replacement_key,p,true.head.body)
        missing=balanced(sorted([*rows[:at],false,*rows[at+1:]],key=lambda v:v.head.lo))
        publish(name+'-omitted',digest(missing),'source-row',facts(missing,true))
        publish(name+'-omitted-digest-only',digest(missing),'source-row',facts(missing,true,False))
        ctx=source[0] if inside else source[1]
        publish(name+'-invented',digest(missing),'extra-row',[replacement_key,p,None,query_packet(ctx,replacement_key,p,p+1),
                query_packet([missing],replacement_key,p,p+1),None])
        changed=balanced([*rows[:at],leaf(k,p,sha(b'local deliberately different value'+true.head.body)),*rows[at+1:]])
        publish(name+'-substituted',digest(changed),'source-row',facts(changed,true))
    extra=leaf(replacement_key,scope.new_raw,sha(b'out of scope'))
    # Correct claimed cardinality, with one impossible ordinal replacing a true row.
    outside=balanced(sorted([extra,*rows[1:]],key=lambda v:v.head.lo))
    publish('bound-violation',digest(outside),'outside',[replacement_key,scope.new_raw,
            query_packet([outside],replacement_key,scope.new_raw,scope.new_raw+1)])
    oversize=balanced(sorted([*rows,extra],key=lambda v:v.head.lo))
    publish('wrong-root-size',digest(oversize),'structural',[opening(oversize,[]),None])
    publish('wrong-signed-count',digest(oversize),'declared-count',None,count=len(rows)+1)
    node,path=cherry(correct)
    x=node.head
    for label,bad in [('inverted-children',Node(Head(2,1,x.lo,x.hi,sha(PAIR+digest(node.right)+digest(node.left))),node.right,node.left)),
                      ('false-subtree-count',Node(Head(3,2,x.lo,x.hi,x.body),node.left,node.right))]:
        wrong=substitute(correct,path,bad)
        publish(label,digest(wrong),'structural',[opening(wrong,path),[native_preimage(bad.left.head),native_preimage(bad.right.head)]])
    pair,route=cherry(correct,lambda v:(v.head.lo[1]<scope.old_raw)!=(v.head.hi[1]<scope.old_raw))
    a,b=pair.left,pair.right
    k,p=a.head.lo
    incorrect=parent(leaf(k,p,sha(b'saturated local test'+a.head.body)),b)
    wrong=substitute(correct,route,incorrect)
    pair_source=[source_fact(a),source_fact(b)]
    pair_opening=opening(wrong,route)
    pair_claim,pair_sig=publish('mixed-epochs-withheld-candidate-leaves',digest(wrong),'saturated-pair',[pair_opening,pair_source])
    x=correct.head
    tall=Node(Head(x.n,scope.height_limit+1,x.lo,x.hi,x.body),correct.left,correct.right)
    publish('height-claim',digest(tall),'structural',[opening(tall,[]),None])
    invalid=b'legacy-untyped-value-that-is-not-a-head'
    publish('invalid-hashed-header',sha(invalid),'structural',[[invalid,[]],None])
    alternate=parent(balanced(rows[:len(rows)//3]),balanced(rows[len(rows)//3:]))
    assert digest(alternate)!=digest(correct) and alternate.head.height<=scope.height_limit
    altmsg=message(scope,digest(alternate));altsig=key.sign(secret,altmsg)
    original_msg,original_sig=publish('mutually-signed-incompatible-heads',digest(correct),'equivocation',[altmsg,altsig])
    rejected(lambda: judge(pub,scope,altmsg,altsig,encode(['source-row',facts(alternate,rows[0])])))
    rejected(lambda: judge(pub,scope,original_msg,original_sig,encode(['equivocation',[original_msg,original_sig]])))
    rawheader=native_preimage(correct.head)
    rejected(lambda: judge(pub,scope,original_msg,original_sig,encode(['structural',[[rawheader,[]],[b'fake left',b'fake right']]])))
    rejected(lambda: judge(pub,scope,original_msg,b'\0'*64,cases[0][3]))
    rejected(lambda: judge(pub,scope,original_msg,original_sig,encode(['silence',None])))
    rejected(lambda: judge(pub,scope,original_msg,original_sig,encode(['saturated-pair',[opening(correct,route),pair_source]])))
    rejected(lambda: judge(pub,scope,pair_claim,pair_sig,encode(['saturated-pair',[pair_opening,pair_source[:1]]])))
    rejected(lambda: judge(pub,scope,pair_claim,pair_sig,encode(['saturated-pair',[pair_opening,pair_source[::-1]]])))
    # The challenger receives an entire available proposal without a fault locator.
    # The alternate bracket is semantically valid even though its digest differs.
    true_tape=full_cut(source[1])
    valid=first_difference(pub,scope,altmsg,altsig,true_tape,full_cut([alternate]))
    assert valid=={'status':'valid','compared':len(rows)}
    last=rows[-1]
    k,p=last.head.lo
    blind=balanced([*rows[:-1],leaf(k,p,sha(b'full-scan test'+last.head.body))])
    blind_msg=message(scope,digest(blind));blind_sig=key.sign(secret,blind_msg)
    false_tape=full_cut([blind])
    found=first_difference(pub,scope,blind_msg,blind_sig,true_tape,false_tape)
    assert found=={'status':'source-row','coordinate':(k,p),'compared':len(rows)}
    discovery=facts(blind,next(v for v in rows if v.head.lo==found['coordinate']),False)
    publish('unhinted-last-row',digest(blind),found['status'],discovery)
    transport=first_difference(pub,scope,blind_msg,blind_sig,true_tape,full_cut([alternate]))
    assert transport=={'status':'candidate-unavailable','compared':0}
    unavailable=first_difference(pub,scope,blind_msg,blind_sig,true_tape,b'')
    assert unavailable==transport
    config=OUT/'sabre464.trust';config.write_bytes(encode(rule))
    packet=OUT/'sabre464.cbor';packet.write_bytes(encode([receipt,carry,data.signed,cases]))
    def fresh(path):
        return json.loads(subprocess.check_output([sys.executable,__file__,'read',config,path]))
    transcript=fresh(packet)
    assert transcript['verdicts']==[v[4] for v in cases]
    single={}
    for label,msg,sig,proof,verdict in cases:
        minimal=encode([b'FCone001',receipt,None,data.signed,msg,sig,proof])
        explicit=encode([b'FCone001',receipt,carry,data.signed,msg,sig,proof])
        single[label]=[len(minimal),len(explicit)]
        if label=='mixed-epochs-withheld-candidate-leaves':
            path=OUT/'sabre464.single';path.write_bytes(minimal)
            assert fresh(path)['verdicts']==[verdict]
    result=dict(case='sabre464',public_signed_original_size=signed_size,previous_raw=scope.old_raw,new_raw=scope.new_raw,
                previous_occurrences=sum(v.head.n for v in source[0]),new_occurrences=len(rows),
                source_receipt_bytes=len(receipt),explicit_prior_CARRY_bytes=len(carry),external_signed_link_bytes=len(encode(data.signed)),
                source_program=rule[1].hex(),cases=[dict(name=name,verdict=result,witness_bytes=len(proof),
                    signed_claim_bytes=len(msg)+len(sig),warm_full_bytes=len(encode([msg,sig,proof])),
                    cold_bytes=single[name][0],cold_explicit_prior_bytes=single[name][1]) for name,msg,sig,proof,result in cases],
                saturated_positions=[a.head.lo[1],b.head.lo[1]],saturated_candidate_leaf_openings=0,
                full_discovery=dict(authorized_native_tape=len(true_tape),candidate_native_tape=len(false_tape),
                    comparisons=found['compared'],recovered_raw_coordinate=p,
                    original_raw_bytes=sum(map(len,data.raw)),returned_source_fact_bytes=len(discovery[3]),
                    distinct_source_peaks=len(scope.new_peaks)),
                cold_report=transcript,negative_checks=8)
    (OUT/'summary.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))


def read(rulefile,path):
    rule=decode(Path(rulefile).read_bytes())
    wire=decode(Path(path).read_bytes())
    if len(wire)==7 and wire[0]==b'FCone001':
        _,receipt,carry,signed,msg,sig,evidence=wire
        cases=[(None,msg,sig,evidence,None)]
    else:
        receipt,carry,signed,cases=wire
    scope,external=authorize(rule,receipt,carry,signed)
    results=[judge(rule[-1],scope,m,sig,proof) for _,m,sig,proof,_ in cases]
    return dict(verdicts=results,scope=scope.token().hex(),original_signed_tree_size=external)


if __name__=='__main__':
    if sys.argv[1:2]==['read']:
        print(json.dumps(read(*sys.argv[2:])))
    else:
        run()
