"""Replay every frozen native query; count wire bytes and lazy planning work."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import time
import model

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
MASK = 2**64-1


def random(state):
    state ^= (state<<13)&MASK
    state ^= state>>7
    state ^= (state<<17)&MASK
    return state


def blocks(arity):
    return (1+8*(arity-1)+48*arity+17+127)//128


def closure_blocks(root,cut):
    todo,at,cost = [root],0,0
    while todo:
        node = todo.pop()
        if at < len(cut) and node==cut[at]:
            at += 1
        else:
            children = node.children()
            cost += blocks(len(children))
            todo.extend(reversed(children))
    assert at==len(cut)
    return cost


def endpoints(row,query):
    n,state = row['n'],row['seed']
    for _ in range(query['samples']):
        if query['query']=='consistency':
            d = query['delta']; state=random(state)
            end = d+1+state%(n-d)
            yield end-d,end
        else:
            kind = query['mode']
            if kind=='historical_uniform':
                state=random(state); end=1+state%n
            else:
                end=n
            if kind=='first': index=0
            elif kind=='last': index=end-1
            elif kind.startswith('recency_'): index=end-min(end,int(kind.split('_')[1]))
            else:
                state=random(state); index=state%end
            yield end,index


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    status=subprocess.check_output(['git','status','--porcelain'],text=True)
    if status:
        raise SystemExit('Run from a clean committed worktree')
    measurements=HERE.parent/'prefix_sizes/native/measurements-2026-09-22.json'
    data=json.loads(measurements.read_text())
    for name,expected in data['metadata']['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest()==expected,name
    sources=[HERE/'model.py',HERE/'account.py',HERE.parent/'lazy_consistency_shapes/model.py',
             HERE.parent/'radix_four/model.py',HERE.parent/'radix_delayed/model.py',HERE.parent/'radix_delayed/mmb_reference.py']
    out={'metadata':{
        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'git_status':status,'measurements_sha256':hashlib.sha256(measurements.read_bytes()).hexdigest(),
        'source_sha256':{str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        'scope':'exact logical wire/hash/descriptor accounting; no native canonical verifier or prover timings',
        'format':'u64 vector length followed by 48-byte digests; endpoint/configuration/checkpoint inputs are external in both formats',
    },'runs':[]}
    for old in data['runs']:
        p,kind=model.Profile(old['low_radix'],old['low_levels']),old['mode']
        row={k:old[k] for k in ('n','seed','repetition','low_radix','low_levels','mode')}
        row['queries']=[]
        inclusion_cache,history_cache={},{}
        for q in old['queries']:
            stats=[]
            for x,y in endpoints(old,q):
                cache=inclusion_cache if q['query']=='inclusion' else history_cache
                if (x,y) not in cache:
                    if q['query']=='inclusion':
                        steps,work=model.path(x,y,p,kind)
                        siblings=sum(len(s) for _,s in steps)
                        b=sum(blocks(len(s)+1) for _,s in steps)
                        cache[x,y]={'siblings':siblings,'branches':len(steps),'canonical_bytes':8+48*siblings,
                                    'canonical_blocks':b+q['leaf_blocks']+1,'baseline_bytes':8+56*siblings+len(steps),
                                    'branch_blocks':b,'extra_cut':0,**work}
                    else:
                        cut,prefix,a,b,work=model.plan(x,y,p,kind)
                        first,last=model.prior.root(x,p,kind),model.prior.root(y,p,kind)
                        exact,count,splits=model.prior.common_cut(first,last)
                        coarse_blocks=closure_blocks(first,exact[:count])+closure_blocks(last,exact)
                        plan_blocks=sum(blocks(op) for op in a+b if op)
                        assert len(cut)>=len(exact)
                        cache[x,y]={'baseline_cut':len(exact),'baseline_bytes':24+56*len(exact)+count+len(exact)+splits,
                                    'baseline_visits':count+len(exact)+2*splits,'baseline_closure_blocks':coarse_blocks,
                                    'canonical_cut':len(cut),'canonical_bytes':8+48*len(cut),
                                    'canonical_blocks':plan_blocks+2,'extra_cut':len(cut)-len(exact),**work}
                stats.append(cache[x,y])
            means={k:sum(x[k] for x in stats)/len(stats) for k in stats[0]}
            assert means['baseline_bytes']==q['mean_logical_bytes']
            if q['query']=='inclusion':
                assert means['siblings']==q['mean_siblings'] and means['branches']==q['mean_branches']
                assert means['branch_blocks']==q['mean_branch_blocks']
            else:
                assert means['baseline_cut']==q['mean_cut'] and means['baseline_visits']==q['mean_generation_node_visits']
                assert means['baseline_closure_blocks']==q['mean_closure_blocks']
            result={k:q[k] for k in ('query','mode','delta','samples') if k in q}
            result.update({'mean_'+k:v for k,v in means.items()})
            result['max_extra_cut']=max(x['extra_cut'] for x in stats)
            result['queries_with_extra_cut']=sum(x['extra_cut']>0 for x in stats)
            result['max_descriptor_nodes']=max(x['nodes'] for x in stats)
            result['max_selection_steps']=max(x['selection_steps'] for x in stats)
            row['queries'].append(result)
        out['runs'].append(row)
        if len(out['runs'])%11==0:
            print('replayed',len(out['runs']),'of',len(data['runs']),flush=True)
    for name,expected in out['metadata']['source_sha256'].items():
        assert hashlib.sha256((REPO/name).read_bytes()).hexdigest()==expected,name
    out['metadata']['finished_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    args.output.write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    main()
