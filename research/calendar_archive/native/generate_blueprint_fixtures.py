import hashlib,json,sys
from pathlib import Path
root=Path.cwd();sys.path.insert(0,str(root/'research/calendar_archive'))
from model import Archive
from geometry import range_mask,range_at,first_score
from compiler import coordinate

def sym(x): return x if x>=0 else ((-x-1)<<1)|1

def digest(words):
    h=hashlib.sha256()
    for x in words: h.update(x.to_bytes(8,'big'))
    return h.hexdigest()
rows=[]
for kind in ['flat','nested','nested8','buffered']:
    a=Archive(kind)
    p=a.program; words=[len(p.base.code),len(p.base.steps),p.stride]
    for i,code in enumerate(p.base.code):
        d=p.descriptors[i]
        words.extend([65535,65535,d.first,d.last,d.activation,255] if code is None else [*code,d.first,d.last,d.activation,d.ordinal])
    for end,pc in p.base.steps: words.extend([end,pc if pc is not None else 0])
    ts=[]
    for H in range(a.height_limit+1):
        v=p.values[H];t=v.template
        words_t=[H,len(t.meta),len(t.stages),sum(len(s.calls) for s in t.stages),t.max_calls]
        for i,m in enumerate(t.meta):
            row=v.rows.get(-i-1)
            words_t.extend([sym(m.left),sym(m.right),m.size,m.stage,m.ordinal,int(row is not None)])
            if row is not None: words_t.extend((2**64-1) if x is None else x for x in row)
        for s in t.stages:
            words_t.extend([sym(s.root),len(s.calls)])
            for c in s.calls: words_t.extend([sym(c.left),sym(c.right),sym(c.result)])
        ts.append({'height':H,'sha256':digest(words_t),'meta_count':len(t.meta),'activation_entries':sum(map(len,v.rows.values()))})
    queries=[]
    ns=sorted({*range(1,65),*(x+d for h in range(2,61) for x in [1<<h] for d in [-2,-1,0,1]),*(first_score(c)-1 for c in range(8,41,4))})
    for n in ns:
        if n>a.limit: continue
        k=range_mask(n).bit_count();root_pc=p.base.steps[k][1]
        for pc in {root_pc,*[j for j,c in enumerate(p.base.code[:p.base.steps[k][0]]) if c is not None][-5:]}:
            if p.base.code[pc] is not None: queries.append([n,pc,str(p.locate(n,pc))])
    rows.append({'mode':kind,'program_sha256':digest(words),'inner_stride':a.inner_stride,'outer_stride':a.outer_stride,'templates':ts,'addresses':queries})
    print(kind,len(ts),len(queries),flush=True)
(root/'research/calendar_archive/native/blueprint-fixtures.json').write_text(json.dumps(rows,separators=(',',':'))+'\n')
