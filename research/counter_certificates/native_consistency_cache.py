"""Compile all prior-issued-size RFC consistency demands in one pass over the genuine chronological hash operands."""

from math import lcm
from types import SimpleNamespace

from native_point_cache_gain import Jobs
from packed_digit_runs import require
from raw_rfc_lifetimes import perfect_address,suffix_address
from rfc_catalog_query import consistency_path


def mixed_points(children,roots,starts,dates,weights,*,prior_weights=None):
    """One uniform actual point and one weighted earlier installed-size request per date."""
    require(len(roots)==len(dates) and all(a<b for a,b in zip([0,*dates],dates)),
            "ordered distinct issued raw sizes required for this exact input adapter")
    policy=[1]*(len(dates)+1) if prior_weights is None else list(prior_weights)
    require(len(policy)==len(dates)+1 and all(type(x) is int and x>=0 for x in policy) and policy[0]>0,
            "use positive earlier-checkpoint population")
    job=Jobs(children,roots,weights=weights,scale_points=True)
    base=job.denominator;denom=base;Z=[];sum_old=0
    for w in policy[:-1]:
        sum_old+=w;Z.append(sum_old);denom=lcm(denom,sum_old)
    factor=denom//base;job.base=[x*factor for x in job.base];job.denominator=denom
    prior=[0]*(dates[-1]+1)
    for p,w in zip([0,*dates],policy,strict=True):prior[p]=w
    ranks=list(prior)
    for p in range(1,len(ranks)):ranks[p]+=ranks[p-1]
    incidence=[0]*len(children)
    for r,z in zip(roots,Z,strict=True):incidence[r]+=denom//z
    for u in reversed(range(len(children))):
        cs=children[u]
        if not cs:continue
        left,right=cs;a=starts[u];j=a+job.size[left];b=j+job.size[right]
        mass=incidence[u]
        job.base[right]+=(ranks[j]-ranks[a])*mass
        job.base[left]+=(ranks[b-1]-ranks[j]+(prior[j] if a else 0))*mass
        incidence[left]+=mass;incidence[right]+=mass
    job.nroots=2*len(roots)
    return job,Z


def coded(plan,e,a,w):
    if w&(w-1)==0:return perfect_address(a+w,w.bit_length()-1)
    return plan.perfect_count+plan.spine_starts[e]+suffix_address(plan.dates[e],a,w)


def enumerate_consistency(plan,denom,Z,*,prior_weights=None):
    """An independent literal RFC SUBPROOF integration for diagnostics on the real calendar."""
    dates=[0,*plan.dates];omega=prior_weights or [1]*len(dates)
    count=[0]*len(plan.values);pairs=0
    for e,n in enumerate(plan.dates):
        unit=denom//Z[e]
        view=SimpleNamespace(n=n,subroot=lambda a,w:coded(plan,e,a,w))
        for i in range(e+1):
            pieces=consistency_path(view,dates[i])
            for v in pieces:count[v]+=unit*omega[i]
            pairs+=1
    return count,pairs
