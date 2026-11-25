"""One-auxiliary-digest consecutive verification on operator-authenticated original raw streams."""

import argparse
import json
from pathlib import Path
from random import Random

from check_mmb_client_stacks import CAPTURE,OUT,literal_optimum,source,stats
from mmb_client_terms import CausalSource,Profile
from mmb_clock_tickets import lowbit
from packed_digit_runs import require
from threshold_forward_verifier import H,IV,Server,bootstrap,fold,open_boot,suffix_widths,transition


def ordinary(src,n,old_pin,atom,claimed):
    t=n+1;h=lowbit(t);seen={old_pin,atom,claimed}
    if t==h:
        require(H(old_pin,atom)==claimed,'bad original no-merge root')
        return [],seen
    a=t-3*h
    before=src.word((1,t-h,2*h)) if a else IV
    needed=[before] if a else []
    l=src.word((0,a,h));right=atom if h==1 else src.word((0,a+h,h))
    needed.append(l)
    if h>1:needed.append(right)
    tail=[] if h==1 else [src.word(v) for v in suffix_widths(n,h)]
    prev=H(before,l);seen.add(prev)
    if h>1:
        prev=H(prev,right);seen.add(prev)
    for w in tail:
        prev=H(prev,w);seen.add(prev)
    require(prev==old_pin,'ordinary old root mismatch')
    merged=H(l,right);cur=H(before,merged);seen.update((merged,cur))
    for w in tail:
        cur=H(cur,w);seen.add(cur)
    if h>1:cur=H(cur,atom)
    require(cur==claimed,'ordinary new root mismatch')
    need=list(dict.fromkeys(x for x in (*needed,*tail) if x not in (IV,atom,old_pin)))
    seen.update(need)
    return need,seen


def reject(call):
    try:call()
    except (ValueError,IndexError,TypeError,EOFError):return
    raise ValueError('false or malformed native update accepted')


def run(case,limit,thresholds,fast_sample=False):
    inputs,dates,authority=source(case,limit)
    n=len(inputs)
    raw=(CAPTURE/(case+'-f-mmb.roots')).read_bytes()
    def known(t):return raw[32*(t-1):32*t] if t else IV
    source_archive=CausalSource(Profile('forward'))
    servers={B:Server(source_archive,B) for B in thresholds}
    clients={B:s.state for B,s in servers.items()}
    measures={B:{k:[] for k in ('wire_bytes','fresh_auxiliary_words','server_active_records')} for B in thresholds}
    vs_cold={B:[] for B in thresholds}
    trace=[];old=IV;native=[]
    last_seen={};last_choice=0;saved=0
    worst={B:None for B in thresholds}
    witness={}
    for end,atom in enumerate(inputs,1):
        pin=source_archive.append(atom)
        require(pin==known(end),'different independent F-MMB root')
        due,available=ordinary(source_archive,end,old,atom,pin)
        native.append(len(due))
        # Keep the exact literal-cache reference for all moderate traces; the largest run may stream just its worst-bound.
        if not fast_sample:trace.append((due,available))
        if any(last_seen.get(w,-1)>=last_choice for w in due):
            last_choice=end;saved+=1
        for w in available:last_seen[w]=end
        for B,s in servers.items():
            prior=clients[B]
            packet,(_,literal)=s.append(atom)
            current,_,_,_=transition(prior,atom,pin,wire=packet)
            require(current==s.state,'held public verifier diverged from the rolling original chronology')
            clients[B]=current
            metrics=measures[B];metrics['wire_bytes'].append(len(packet));metrics['fresh_auxiliary_words'].append(literal)
            metrics['server_active_records'].append(len(s.rows));vs_cold[B].append(literal-len(due))
            if worst[B] is None or literal>worst[B][0]:worst[B]=(literal,end,len(packet),len(due))
            # q=3*2^h literals cover two old h-level peaks and all smaller right peaks of the old root.
            q=end+1;d=lowbit(q)
            if q==3*d and d>=16:
                witness.setdefault(end,{'old':len(due),'extra':{}})['extra'][B]=[literal,len(packet)]
            if end in (63,1001) and packet:
                reject(lambda:transition(prior,atom,bytes(x^1 for x in pin),wire=packet))
                reject(lambda:transition(prior,bytes(x^1 for x in atom),pin,wire=packet))
                reject(lambda:transition(prior,atom,pin,wire=packet+b'z'))
        old=pin
    boots={}
    for B in thresholds:
        sample=[]
        for end in sorted(set(dates+[n,*list(witness)[-2:]])):
            if end>n:continue
            w=bootstrap(source_archive,end,B)
            s=open_boot(end,known(end),B,w)
            provider=Server(source_archive,B,end)
            require(s==provider.state,'cold root did not reconstruct the same pending client records')
            active=len(provider.rows)
            if w:reject(lambda:open_boot(end,known(end),B,w[:-1]+bytes([w[-1]^1])))
            if end<n:
                q,_,_,_=transition(s,inputs[end],known(end+1),wire=provider.append(inputs[end])[0])
                require(q==provider.state,'arbitrary old bootstrap cannot continue')
            sample.append([end,len(w),active])
        boots[B]=sample
    one_word=sum(native)-saved
    require(not trace or literal_optimum(trace,1)==one_word,'direct one-slot literal bound mismatch')
    return dict(case=case,original_source=authority,through=n,checked_every_head=True,known_current_atom=True,
                private_state='one additional SHA-256 head plus the stipulated original head and count',
                ordinary_literal_auxiliary_words=stats(native),
                direct_optimal_one_word_cache_sum=one_word,
                separate_native_digest_bytes_per_append=32,
                thresholds={B:{'roll':{k:stats(v) for k,v in vals.items()},'worst':worst[B],
                               'extra_minus_cold_total':sum(vs_cold[B]),'bootstrap_samples':boots[B]}
                            for B,vals in measures.items()},large_merge_dates=witness)


if __name__=='__main__':
    cli=argparse.ArgumentParser()
    cli.add_argument('case',choices=('sabre','go49152','go','argon'))
    cli.add_argument('--limit',type=int)
    cli.add_argument('--thresholds',nargs='+',type=int,default=[2,4,8,16,32])
    cli.add_argument('--omit-offline-cache',action='store_true')
    opts=cli.parse_args()
    result=run(opts.case,opts.limit,opts.thresholds,opts.omit_offline_cache)
    OUT.mkdir(parents=True,exist_ok=True)
    (OUT/(opts.case+'-'+str(result['through'])+'-threshold.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(opts.case,result['ordinary_literal_auxiliary_words'],result['direct_optimal_one_word_cache_sum'])
    for b,v in result['thresholds'].items():print(b,v['roll']['fresh_auxiliary_words'],v['roll']['wire_bytes'],flush=True)
