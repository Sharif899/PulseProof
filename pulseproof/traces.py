"""Trace assembly, critical path and service dependency analysis."""
from __future__ import annotations
from collections import defaultdict,Counter
from .models import Span
from .stats import percentile,mean

def assemble(spans):
    by_id={s.span_id:s for s in spans}
    if len(by_id)!=len(spans): raise ValueError("duplicate span id")
    children=defaultdict(list); roots=[]
    for span in spans:
        if span.parent_id and span.parent_id in by_id:
            children[span.parent_id].append(span)
        else:
            roots.append(span)
    def node(span,seen):
        if span.span_id in seen: raise ValueError("trace cycle")
        kids=[node(c,seen|{span.span_id}) for c in sorted(children[span.span_id],key=lambda x:x.start)]
        child_time=sum(c["duration_ms"] for c in kids)
        return {"span":span.to_dict(),"duration_ms":span.duration_ms,
                "self_ms":max(0.0,span.duration_ms-child_time),"children":kids}
    if spans and not roots:
        raise ValueError("trace cycle")
    return [node(root,set()) for root in sorted(roots,key=lambda x:x.start)]

def critical_path(spans):
    if not spans: return []
    by_id={s.span_id:s for s in spans}; children=defaultdict(list)
    for span in spans:
        if span.parent_id in by_id: children[span.parent_id].append(span)
    roots=[s for s in spans if not s.parent_id or s.parent_id not in by_id]
    def best(span,seen):
        if span.span_id in seen: raise ValueError("trace cycle")
        options=[best(c,seen|{span.span_id}) for c in children[span.span_id]]
        tail=max(options,key=lambda path:sum(x.duration_ms for x in path),default=[])
        return [span]+tail
    path=max((best(r,set()) for r in roots),key=lambda p:sum(x.duration_ms for x in p),default=[])
    return [{"span_id":s.span_id,"service":s.service,"operation":s.operation,
             "duration_ms":s.duration_ms,"error":s.error} for s in path]

def service_stats(spans):
    grouped=defaultdict(list); errors=Counter()
    for span in spans:
        grouped[(span.service,span.operation)].append(span.duration_ms)
        if span.error: errors[(span.service,span.operation)]+=1
    rows=[]
    for key,values in grouped.items():
        rows.append({"service":key[0],"operation":key[1],"count":len(values),
                     "errors":errors[key],"error_rate":errors[key]/len(values),
                     "mean_ms":mean(values),"p50_ms":percentile(values,50),
                     "p95_ms":percentile(values,95),"p99_ms":percentile(values,99),
                     "max_ms":max(values)})
    return sorted(rows,key=lambda r:r["p95_ms"],reverse=True)

def dependencies(spans):
    by_id={s.span_id:s for s in spans}; edges=Counter(); latency=defaultdict(list)
    for span in spans:
        parent=by_id.get(span.parent_id or "")
        if parent and parent.service!=span.service:
            key=(parent.service,span.service); edges[key]+=1; latency[key].append(span.duration_ms)
    return [{"from":k[0],"to":k[1],"calls":v,"mean_ms":mean(latency[k]),
             "p95_ms":percentile(latency[k],95)} for k,v in edges.most_common()]

def trace_summary(spans):
    if not spans:
        return {"spans":0,"services":0,"duration_ms":0.0,"errors":0,"roots":0}
    start=min(s.start for s in spans); end=max(s.end for s in spans)
    ids={s.span_id for s in spans}
    return {"spans":len(spans),"services":len({s.service for s in spans}),
            "duration_ms":(end-start).total_seconds()*1000,
            "errors":sum(1 for s in spans if s.error),
            "roots":sum(1 for s in spans if not s.parent_id or s.parent_id not in ids),
            "critical_path":critical_path(spans),"dependencies":dependencies(spans)}
