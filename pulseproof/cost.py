"""Observability cost estimation and cardinality control."""
from __future__ import annotations
import math
from collections import Counter

def metric_cost(series,points_per_day,price_per_million_points,retention_days=30):
    if series<0 or points_per_day<0 or price_per_million_points<0:
        raise ValueError("negative cost input")
    points=series*points_per_day
    daily=points/1_000_000*price_per_million_points
    return {"series":series,"points_per_day":points,"daily_cost":daily,
            "monthly_cost":daily*30,"retention_days":retention_days,
            "stored_points":points*retention_days}

def cardinality(labels_list):
    combos=Counter()
    keys=set()
    for labels in labels_list:
        keys.update(labels.keys())
        combos[tuple(sorted(labels.items()))]+=1
    per_key={}
    for key in keys:
        per_key[key]=len({labels.get(key) for labels in labels_list})
    return {"series":len(combos),"label_keys":sorted(keys),
            "values_per_key":per_key,
            "risk":"critical" if len(combos)>100000 else "warning" if len(combos)>10000 else "healthy"}

def log_cost(gb_per_day,price_per_gb,retention_days=30,compression_ratio=0.2):
    if gb_per_day<0 or price_per_gb<0 or not 0<compression_ratio<=1:
        raise ValueError("invalid log cost input")
    stored=gb_per_day*retention_days*compression_ratio
    return {"gb_per_day":gb_per_day,"stored_gb":stored,
            "monthly_ingest_cost":gb_per_day*30*price_per_gb,
            "retention_days":retention_days}

def sampling_plan(requests_per_day,target_traces_per_day,error_rate=0.01):
    if requests_per_day<=0 or target_traces_per_day<0:
        raise ValueError("invalid sampling input")
    errors=requests_per_day*error_rate
    remaining=max(0,target_traces_per_day-errors)
    success=requests_per_day-errors
    rate=min(1.0,remaining/success) if success else 0.0
    return {"keep_all_errors":True,"expected_error_traces":errors,
            "success_sample_rate":rate,
            "expected_total":errors+success*rate}

def budget_alert(monthly_cost,budget):
    if budget<=0: raise ValueError("budget must be positive")
    ratio=monthly_cost/budget
    return {"monthly_cost":monthly_cost,"budget":budget,"ratio":ratio,
            "status":"critical" if ratio>=1 else "warning" if ratio>=0.8 else "healthy",
            "days_until_budget_exhausted":30/ratio if ratio else None}
