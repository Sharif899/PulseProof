"""Queueing and capacity maths for reliability planning."""
from __future__ import annotations
import math
from .stats import clean,mean,percentile

def utilisation(arrival_rate,service_rate,servers=1):
    if arrival_rate<0 or service_rate<=0 or servers<1: raise ValueError("invalid rates")
    return arrival_rate/(service_rate*servers)

def mm1(arrival_rate,service_rate):
    rho=utilisation(arrival_rate,service_rate)
    if rho>=1:
        return {"stable":False,"utilisation":rho,"mean_wait":None,"mean_system":None,"mean_queue":None}
    wait=rho/(service_rate-arrival_rate)
    system=1/(service_rate-arrival_rate)
    return {"stable":True,"utilisation":rho,"mean_wait":wait,"mean_system":system,
            "mean_queue":arrival_rate*wait,"mean_in_system":arrival_rate*system}

def erlang_b(traffic,servers):
    if traffic<0 or servers<1: raise ValueError("invalid traffic")
    value=1.0
    for n in range(1,servers+1):
        value=(traffic*value)/(n+traffic*value)
    return value

def erlang_c(arrival_rate,service_rate,servers):
    if servers<1: raise ValueError("servers required")
    traffic=arrival_rate/service_rate; rho=traffic/servers
    if rho>=1:
        return {"stable":False,"utilisation":rho,"wait_probability":1.0,"mean_wait":None}
    b=erlang_b(traffic,servers)
    wait_probability=b/(1-rho+rho*b)
    mean_wait=wait_probability/(servers*service_rate-arrival_rate)
    return {"stable":True,"utilisation":rho,"traffic_erlangs":traffic,
            "wait_probability":wait_probability,"mean_wait":mean_wait,
            "mean_queue":arrival_rate*mean_wait}

def servers_needed(arrival_rate,service_rate,target_utilisation=0.75,max_servers=10000):
    if not 0<target_utilisation<1: raise ValueError("target utilisation invalid")
    needed=math.ceil(arrival_rate/(service_rate*target_utilisation))
    if needed>max_servers: raise ValueError("server estimate exceeds bound")
    return max(1,needed)

def littles_law(arrival_rate,time_in_system):
    if arrival_rate<0 or time_in_system<0: raise ValueError("negative input")
    return arrival_rate*time_in_system

def latency_budget(total_ms,parts):
    if total_ms<=0: raise ValueError("budget must be positive")
    used=sum(clean(parts.values()))
    return {"budget_ms":total_ms,"used_ms":used,"remaining_ms":total_ms-used,
            "within":used<=total_ms,
            "parts":{k:{"ms":v,"share":v/total_ms} for k,v in parts.items()}}

def concurrency_from_latency(requests_per_second,latency_ms):
    if requests_per_second<0 or latency_ms<0: raise ValueError("negative input")
    return requests_per_second*latency_ms/1000

def saturation_table(arrival_rates,service_rate,servers):
    return [{"arrival_rate":rate,**erlang_c(rate,service_rate,servers)} for rate in arrival_rates]

def percentile_capacity(values,target_p95):
    xs=clean(values)
    if target_p95<=0: raise ValueError("target must be positive")
    p95=percentile(xs,95)
    return {"p95":p95,"target":target_p95,"headroom_ratio":target_p95/p95 if p95 else None,
            "within":p95<=target_p95,"mean":mean(xs)}
