"""Extremal minimum vertex cover and a matching lower certificate for original group/leaf words."""

from collections import deque

from packed_digit_runs import require


def certify(adj,num_right,covered_left,covered_right,matching):
    """Check any proposed optimal unit-word solution and its dual in one walk over the original incidences."""
    ml=dict(matching)
    require(all(type(u) is int and 0<=u<len(adj) for u in covered_left)
            and all(type(r) is int and 0<=r<num_right for r in covered_right)
            and len(ml)==len(matching)==len(set(ml.values()))==len(covered_left)+len(covered_right),
            'malformed native word cover or matching')
    witnesses=0
    for u,neighbors in enumerate(adj):
        target=ml.get(u)
        found=False
        for r in neighbors:
            require(u in covered_left or r in covered_right,'uncovered original incidence')
            if r==target:
                found=True
        witnesses+=found
    require(witnesses==len(matching),'matching includes a nonexistent original incidence')


def cover(adj,num_right):
    """Hopcroft–Karp followed by reverse alternating reachability for compatibility with the wire."""
    m=len(adj)
    inf=m+1
    left=[-1]*m
    right=[-1]*num_right
    while True:
        distance=[inf if mate!=-1 else 0 for mate in left]
        queue=deque(u for u in range(m) if distance[u]==0)
        limit=inf
        while queue:
            u=queue.popleft()
            if distance[u]>=limit:
                continue
            for r in adj[u]:
                v=right[r]
                if v==-1:
                    limit=distance[u]+1
                elif distance[v]==inf:
                    distance[v]=distance[u]+1
                    queue.append(v)
        if limit==inf:
            break
        cursor=[0]*m
        for start in range(m):
            if left[start]!=-1 or distance[start]!=0:
                continue
            path=[start]
            edge=[]
            while path:
                u=path[-1]
                if cursor[u]==len(adj[u]):
                    distance[u]=inf
                    path.pop()
                    if edge:
                        edge.pop()
                    continue
                r=adj[u][cursor[u]]
                cursor[u]+=1
                v=right[r]
                if v==-1:
                    if distance[u]+1!=limit:
                        continue
                    edge.append(r)
                    for old,nxt in zip(path,edge,strict=True):
                        left[old]=nxt
                        right[nxt]=old
                    break
                if distance[v]==distance[u]+1 and distance[v]<limit:
                    path.append(v)
                    edge.append(r)
    rev=[[] for _ in right]
    for u,neighbors in enumerate(adj):
        for r in neighbors:
            rev[r].append(u)
    reached_right={r for r,mate in enumerate(right) if mate==-1}
    reached_left=set()
    queue=deque(reached_right)
    while queue:
        r=queue.popleft()
        for u in rev[r]:
            if left[u]==r or u in reached_left:
                continue
            reached_left.add(u)
            mate=left[u]
            require(mate!=-1,'incomplete maximum matching')
            if mate not in reached_right:
                reached_right.add(mate)
                queue.append(mate)
    selected_right=set(range(num_right))-reached_right
    matching=tuple((u,r) for u,r in enumerate(left) if r!=-1)
    require(len(matching)==len(reached_left)+len(selected_right),'word cover and matching certificate differ')
    return reached_left,selected_right,matching
