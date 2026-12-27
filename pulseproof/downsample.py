"""Time series bucketing, retention and rollup planning."""
from __future__ import annotations
from collections import defaultdict
from datetime import timedelta
from .models import MetricPoint,parse_time
from .stats import mean,percentile

def bucketize(points,bucket_seconds=300):
    if bucket_seconds<1 or bucket_seconds>86400: raise ValueError("invalid bucket")
    grouped=defaultdict(list)
    for point in points:
        epoch=int(point.timestamp.timestamp())
        start=epoch-(epoch%bucket_seconds)
        grouped[(point.service,point.metric,start)].append(point.value)
    rows=[]
    for (service,metric,start),values in sorted(grouped.items()):
        rows.append({"service":service,"metric":metric,"bucket_start_epoch":start,
                     "count":len(values),"mean":mean(values),"min":min(values),
                     "max":max(values),"p95":percentile(values,95),
                     "last":values[-1]})
    return rows

def rollup_points(points,bucket_seconds=300):
    return [MetricPoint(row["service"],row["metric"],row["mean"],
                        parse_time(row["bucket_start_epoch"]),
                        {"rollup":str(bucket_seconds),"count":str(row["count"])})
            for row in bucketize(points,bucket_seconds)]

def retention_plan(points,now,raw_days=7,rollup_days=90):
    current=parse_time(now)
    raw_cutoff=current-timedelta(days=raw_days)
    rollup_cutoff=current-timedelta(days=rollup_days)
    keep=[p for p in points if p.timestamp>=raw_cutoff]
    roll=[p for p in points if rollup_cutoff<=p.timestamp<raw_cutoff]
    drop=[p for p in points if p.timestamp<rollup_cutoff]
    return {"keep_raw":len(keep),"rollup":len(roll),"drop":len(drop),
            "estimated_rollup_points":len(bucketize(roll,3600)) if roll else 0}

def fill_gaps(points,step_seconds=60,max_fill=10000):
    if not points: return []
    ordered=sorted(points,key=lambda p:p.timestamp)
    out=[ordered[0]]
    for point in ordered[1:]:
        gap=(point.timestamp-out[-1].timestamp).total_seconds()
        fills=int(gap//step_seconds)-1
        if fills>max_fill: raise ValueError("gap too large to fill")
        previous=out[-1]
        for index in range(1,fills+1):
            out.append(MetricPoint(previous.service,previous.metric,previous.value,
                                   previous.timestamp+timedelta(seconds=step_seconds*index),
                                   {**previous.labels,"filled":"true"}))
        out.append(point)
    return out

def compressibility(points):
    if not points: return {"points":0,"unique_values":0,"ratio":0.0}
    unique=len({round(p.value,6) for p in points})
    return {"points":len(points),"unique_values":unique,
            "ratio":unique/len(points)}
