"""Service topology risk, blast radius and dependency paths."""
from __future__ import annotations
from collections import defaultdict,deque

def build(edges):
    graph=defaultdict(set); reverse=defaultdict(set); nodes=set()
    for edge in edges:
        source=edge["from"]; target=edge["to"]
        if source==target: continue
        graph[source].add(target); reverse[target].add(source)
        nodes.update([source,target])
    return {"nodes":sorted(nodes),
            "edges":[{"from":s,"to":t} for s in sorted(graph) for t in sorted(graph[s])],
            "graph":graph,"reverse":reverse}

def blast_radius(edges,service):
    topo=build(edges); seen=set(); queue=deque([service])
    while queue:
        node=queue.popleft()
        for caller in topo["reverse"].get(node,[]):
            if caller not in seen:
                seen.add(caller); queue.append(caller)
    return sorted(seen)

def dependencies_of(edges,service):
    topo=build(edges); seen=set(); queue=deque([service])
    while queue:
        node=queue.popleft()
        for target in topo["graph"].get(node,[]):
            if target not in seen:
                seen.add(target); queue.append(target)
    return sorted(seen)

def shortest_path(edges,start,goal):
    topo=build(edges); queue=deque([(start,[start])]); seen={start}
    while queue:
        node,path=queue.popleft()
        if node==goal: return path
        for target in sorted(topo["graph"].get(node,[])):
            if target not in seen:
                seen.add(target); queue.append((target,path+[target]))
    return []

def cycles(edges):
    topo=build(edges); found=[]; visiting=set(); visited=set(); stack=[]
    def visit(node):
        visiting.add(node); stack.append(node)
        for target in topo["graph"].get(node,[]):
            if target in visiting:
                found.append(stack[stack.index(target):]+[target])
            elif target not in visited:
                visit(target)
        stack.pop(); visiting.remove(node); visited.add(node)
    for node in topo["nodes"]:
        if node not in visited: visit(node)
    return found

def risk_report(edges,health):
    topo=build(edges); rows=[]
    for node in topo["nodes"]:
        callers=blast_radius(edges,node); deps=dependencies_of(edges,node)
        score=max(0.0,min(100.0,(100-health.get(node,100))*0.6+len(callers)*8+len(deps)*3))
        rows.append({"service":node,"health":health.get(node,100),
                     "blast_radius":callers,"dependencies":deps,
                     "risk_score":round(score,2)})
    return sorted(rows,key=lambda r:r["risk_score"],reverse=True)

def single_points(edges):
    topo=build(edges)
    return [node for node in topo["nodes"]
            if len(blast_radius(edges,node))>=2 and len(topo["reverse"].get(node,[]))>=1]
