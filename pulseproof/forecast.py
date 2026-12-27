"""Capacity forecasting with transparent linear and Holt style models."""
from __future__ import annotations
import math
from .stats import clean,linear_regression,mean,percentile

def linear_forecast(values,horizon):
    xs=clean(values)
    if len(xs)<3: raise ValueError("at least three points required")
    if horizon<1 or horizon>365: raise ValueError("horizon must be 1..365")
    model=linear_regression(list(range(len(xs))),xs)
    points=[]
    for step in range(1,horizon+1):
        x=len(xs)-1+step; value=model["intercept"]+model["slope"]*x
        band=1.96*model["residual_stdev"]*math.sqrt(1+step/len(xs))
        points.append({"step":step,"value":value,"lower":value-band,"upper":value+band})
    return {"model":"linear","slope":model["slope"],"intercept":model["intercept"],
            "r2":model["r2"],"residual_stdev":model["residual_stdev"],"points":points}

def holt_forecast(values,horizon,alpha=0.4,beta=0.2):
    xs=clean(values)
    if len(xs)<3: raise ValueError("at least three points required")
    if not 0<alpha<=1 or not 0<=beta<=1: raise ValueError("invalid smoothing")
    level=xs[0]; trend=xs[1]-xs[0]; errors=[]
    for x in xs[1:]:
        predicted=level+trend; errors.append(x-predicted)
        new_level=alpha*x+(1-alpha)*(level+trend)
        trend=beta*(new_level-level)+(1-beta)*trend; level=new_level
    sd=math.sqrt(mean([e*e for e in errors])) if errors else 0.0
    points=[]
    for step in range(1,horizon+1):
        value=level+step*trend; band=1.96*sd*math.sqrt(step)
        points.append({"step":step,"value":value,"lower":value-band,"upper":value+band})
    return {"model":"holt","level":level,"trend":trend,"rmse":sd,"points":points}

def saturation(values,capacity,horizon=90):
    if capacity<=0: raise ValueError("capacity must be positive")
    forecast=linear_forecast(values,horizon)
    current=values[-1] if values else 0.0
    days=None
    for point in forecast["points"]:
        if point["value"]>=capacity:
            days=point["step"]; break
    return {"current":current,"capacity":capacity,
            "utilisation":current/capacity,"days_to_saturation":days,
            "slope_per_step":forecast["slope"],"r2":forecast["r2"],
            "risk":"critical" if days is not None and days<=14 else
                   "warning" if days is not None and days<=45 else "healthy"}

def headroom(values,capacity):
    xs=clean(values)
    if capacity<=0: raise ValueError("capacity must be positive")
    peak=max(xs) if xs else 0.0; p95=percentile(xs,95)
    return {"peak":peak,"p95":p95,"capacity":capacity,
            "peak_headroom":capacity-peak,"p95_headroom":capacity-p95,
            "peak_utilisation":peak/capacity,"p95_utilisation":p95/capacity}

def backtest(values,train_fraction=0.7):
    xs=clean(values)
    if len(xs)<10: raise ValueError("at least ten points required")
    split=max(3,int(len(xs)*train_fraction))
    if split>=len(xs): split=len(xs)-1
    forecast=linear_forecast(xs[:split],len(xs)-split)
    actual=xs[split:]; predicted=[p["value"] for p in forecast["points"]]
    errors=[a-p for a,p in zip(actual,predicted)]
    mae=mean([abs(e) for e in errors])
    mape=mean([abs(e/a) for e,a in zip(errors,actual) if a!=0])
    return {"train":split,"test":len(actual),"mae":mae,"mape":mape,
            "rmse":math.sqrt(mean([e*e for e in errors]))}
