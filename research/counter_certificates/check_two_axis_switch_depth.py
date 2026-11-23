"""Construct real SHA-routed names for which two field switches beat either possible one-switch direction."""

from hashlib import sha256
import json
from pathlib import Path

from check_two_axis_layout import OUT,radix
from ct_balance_log import route
from two_axis_layout import Training,field


def one_switch(target,keys,values,widths,initial):
    """Exhaust every possible first-to-second switch on the target's path in discriminating-bit order."""
    others=set(keys)-{target}
    cost=[]
    depth=0
    while True:
        other_axis=1-initial
        target_value=values[other_axis][target]
        remaining={v^target_value for v in (values[other_axis][k] for k in others)}
        if 0 not in remaining:
            cost.append(depth+len({v.bit_length() for v in remaining}))
        if not others:
            break
        target_value=values[initial][target]
        first=max((values[initial][k]^target_value).bit_length()-1 for k in others)
        if first<0:
            break
        others={k for k in others if not (values[initial][k]^target_value)>>first&1}
        depth+=1
    return min(cost)


def fixture(d):
    bits=8*(2*d+2)
    base=b"0"*(2*d+2)
    hot_name=base+b"/target"
    hot=route(hot_name)
    names={hot:hot_name}
    trials=0
    def chosen(pos,delta):
        nonlocal trials
        stem=b"0"*pos+b"1/"+str(pos).encode()+b"/"
        nonce=0
        while True:
            value=stem+str(nonce).encode()
            h=route(value);trials+=1
            if (h^hot).bit_length()==delta:
                assert h not in names
                names[h]=value
                return
            nonce+=1
    for i in range(d):
        chosen(i,256)
    m=4*d*(1<<d)
    for i in range(m):
        value=b"0"*d+b"1/B/"+str(i).encode()
        h=route(value)
        assert h not in names
        names[h]=value
    b_keys=[k for k,name in names.items() if name.startswith(b"0"*d+b"1/B/")]
    b_mismatch={256-(v^hot).bit_length() for v in b_keys}
    assert set(range(1,d+1))<=b_mismatch
    for i in range(d):
        chosen(d+1+i,256-(d+1))
    values=({k:field(v,bits) for k,v in names.items()},{k:k for k in names})
    widths=(bits,256)
    depths=[one_switch(hot,names,values,widths,a) for a in (0,1)]
    assert min(depths)>=d
    groups=list(names)
    other_depths=[]
    hot_plan=[]
    for axis,expected in ((1,0),(0,8*d+7),(1,d+1)):
        data=values[axis]
        bit=(min(data[k] for k in groups)^max(data[k] for k in groups)).bit_length()-1
        assert widths[axis]-1-bit==expected
        cold=[k for k in groups if (data[k]^data[hot])>>bit&1]
        groups=[k for k in groups if not (data[k]^data[hot])>>bit&1]
        assert cold and groups
        hot_plan.append((axis,expected,len(cold)))
        root=radix(cold,values[1],256,1)
        stack=[(root,1+len(other_depths))]
        maximum=0
        while stack:
            v,n=stack.pop()
            if type(v) is tuple:
                stack.extend(((v[2],n+1),(v[3],n+1)))
            else:
                maximum=max(maximum,n)
        other_depths.append(maximum)
    assert groups==[hot]
    dates={k:3 if k==hot else 1 for k in names}
    model=Training(names,dates,bits)
    fitted=model.best(max(other_depths))
    assert fitted.cost==len(names)-1+3
    return dict(d=d,keys=len(names),unscreened_b_names=m,bits=bits,hash_trials_for_a_and_c=trials,
                first_literal_depth=depths[0],first_hash_depth=depths[1],two_switch_depth=3,
                tested_global_height=max(other_depths),exact_capped_cost=fitted.cost,
                exact_capped_height=fitted.height,known_hot_path=hot_plan,
                names_sha256=sha256(b"\0".join(sorted(names.values()))).hexdigest())


if __name__=="__main__":
    results=[fixture(d) for d in (5,7,9)]
    OUT.mkdir(exist_ok=True,parents=True)
    (OUT/"switch-depth.json").write_text(json.dumps(results,indent=2)+"\n")
    print(json.dumps(results))
