"""SLO, error budget and multi window burn rate calculations."""
from __future__ import annotations
from datetime import datetime,timedelta,timezone
from .models import Event,SLO,parse_time
from .stats import clamp,percentile

def window_events(events,slo:SLO,now=None,hours=None):
    end=parse_time(now or datetime.now(timezone.utc))
    span=timedelta(hours=hours) if hours else timedelta(days=slo.window_days)
    start=end-span
    return [e for e in events if e.service==slo.service and start<=e.timestamp<=end]

def evaluate(events,slo:SLO,now=None):
    rows=window_events(events,slo,now)
    total=sum(e.total for e in rows); good=sum(e.good for e in rows); bad=total-good
    availability=good/total if total else 1.0
    error_rate=bad/total if total else 0.0
    allowed_bad=slo.allowed_error_rate*total
    remaining=allowed_bad-bad
    budget_fraction=remaining/allowed_bad if allowed_bad else 1.0
    burn=error_rate/slo.allowed_error_rate if slo.allowed_error_rate else 0.0
    lat=[e.latency_ms for e in rows if e.latency_ms is not None]
    if total==0: status="no data"
    elif availability>=slo.target and burn<1: status="healthy"
    elif burn>=4: status="critical"
    elif burn>=1: status="at risk"
    else: status="healthy"
    return {"service":slo.service,"name":slo.name,"target":slo.target,
            "window_days":slo.window_days,"total":total,"good":good,"bad":bad,
            "availability":availability,"error_rate":error_rate,
            "allowed_bad":allowed_bad,"budget_remaining_events":remaining,
            "budget_remaining_fraction":budget_fraction,"burn_rate":burn,
            "status":status,"latency_p50_ms":percentile(lat,50),
            "latency_p95_ms":percentile(lat,95),"latency_p99_ms":percentile(lat,99),
            "samples":len(rows)}

def burn_rate(events,slo:SLO,hours,now=None):
    rows=window_events(events,slo,now,hours=hours)
    total=sum(e.total for e in rows); bad=sum(e.bad for e in rows)
    if not total: return {"hours":hours,"total":0,"bad":0,"error_rate":0.0,"burn_rate":0.0}
    er=bad/total
    return {"hours":hours,"total":total,"bad":bad,"error_rate":er,
            "burn_rate":er/slo.allowed_error_rate}

def multi_window(events,slo:SLO,now=None):
    windows=[burn_rate(events,slo,h,now) for h in (1,6,24,72,24*7,24*30)]
    fast=windows[0]["burn_rate"]>=14.4 and windows[1]["burn_rate"]>=14.4
    slow=windows[2]["burn_rate"]>=3 and windows[3]["burn_rate"]>=3
    ticket=windows[4]["burn_rate"]>=1 and windows[5]["burn_rate"]>=1
    severity="critical" if fast else "warning" if slow else "info" if ticket else "none"
    return {"windows":windows,"fast_burn":fast,"slow_burn":slow,
            "ticket_burn":ticket,"severity":severity,
            "recommendation":("Page now and freeze risky releases" if fast else
                              "Investigate today and protect the budget" if slow else
                              "Create a reliability ticket" if ticket else
                              "No burn alert")}

def exhaustion_projection(events,slo:SLO,now=None):
    result=evaluate(events,slo,now)
    remaining=result["budget_remaining_events"]
    recent=burn_rate(events,slo,24,now)
    daily_bad=recent["bad"]
    if remaining<=0:
        return {"exhausted":True,"days_remaining":0.0,"daily_bad_events":daily_bad}
    if daily_bad<=0:
        return {"exhausted":False,"days_remaining":None,"daily_bad_events":0}
    return {"exhausted":False,"days_remaining":remaining/daily_bad,
            "daily_bad_events":daily_bad}

def required_good(total:int,target:float)->int:
    if total<0: raise ValueError("total cannot be negative")
    import math
    return math.ceil(total*target)

def release_gate(events,slo:SLO,now=None):
    result=evaluate(events,slo,now); mw=multi_window(events,slo,now)
    allowed=result["budget_remaining_fraction"]>0 and not mw["fast_burn"]
    return {"allowed":allowed,"status":result["status"],"burn_rate":result["burn_rate"],
            "budget_remaining_fraction":result["budget_remaining_fraction"],
            "reason":"Budget available" if allowed else "Error budget protection blocks release"}

def score(events,slo:SLO,now=None):
    r=evaluate(events,slo,now)
    if r["total"]==0: return 0.0
    budget=clamp(r["budget_remaining_fraction"],0,1)*50
    burn=max(0.0,1-min(r["burn_rate"],4)/4)*30
    availability=clamp((r["availability"]-0.9)/0.1,0,1)*20
    return round(budget+burn+availability,2)
