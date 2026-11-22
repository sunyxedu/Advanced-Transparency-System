"""Exact real keyed-range frontier counts under an ordered leaf layout, with actual old raw windows."""

from rank_page_cover import split_size


def native_directions(snapshot):
    out=[]
    def visit(pid,start,n,left,right):
        if n==0:
            return
        page=snapshot.page(pid)
        if n==1:
            if page.level:
                child=page.slots[start]
                visit(child,0,len(snapshot.page(child).slots),left,right)
            else:
                out.append((left,right))
        else:
            a=split_size(n)
            visit(pid,start,a,left+1,right)
            visit(pid,start+a,n-a,left,right+1)
    root=snapshot.head.page
    visit(root,0,len(snapshot.page(root).slots),0,0)
    return out


def real_complete(keys,directions):
    """All nonempty per-route windows by distinct ordinal result intervals; choose a shortest attaining query."""
    n=len(keys)
    assert len(directions)==n
    total=windows=0
    best=None
    top=[]
    start=0
    while start<n:
        key=keys[start][0]
        stop=start
        partial=0
        biggest=-1
        local=None
        while stop<n and keys[stop][0]==key:
            rank=max(0,stop-1)
            right=directions[rank][1]
            if right>=biggest:
                biggest,at=right,stop
            partial+=right
            stop+=1
            left=directions[min(n-1,stop)][0]
            windows+=stop-start
            total+=partial+(stop-start)*left
            candidate=(biggest+left,at-stop,key,keys[at][1],keys[stop-1][1]+1)
            if local is None or candidate>local:
                local=candidate
        if best is None or local>best:
            best=local
        top.append(local)
        start=stop
    return dict(windows=windows,total_hidden=total,maximum=best[0] if best else 0,
                selected_results=-best[1] if best else 0),sorted(top,reverse=True)
