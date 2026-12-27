"""Numerical primitives implemented from scratch with explicit edge rules."""
from __future__ import annotations
import math
from collections.abc import Iterable, Sequence

def clean(values: Iterable[float]) -> list[float]:
    out=[]
    for v in values:
        if isinstance(v,bool) or not isinstance(v,(int,float)):
            raise TypeError("numeric value required")
        x=float(v)
        if not math.isfinite(x):
            raise ValueError("finite value required")
        out.append(x)
    return out

def mean(values: Iterable[float]) -> float:
    xs=clean(values)
    return sum(xs)/len(xs) if xs else 0.0

def median(values: Iterable[float]) -> float:
    return percentile(values,50)

def percentile(values: Iterable[float], p: float) -> float:
    if isinstance(p,bool) or not 0 <= p <= 100:
        raise ValueError("percentile must be between 0 and 100")
    xs=sorted(clean(values))
    if not xs:
        return 0.0
    if len(xs)==1:
        return xs[0]
    rank=(p/100)*(len(xs)-1)
    lo=math.floor(rank); hi=math.ceil(rank)
    if lo==hi:
        return xs[lo]
    return xs[lo]+(xs[hi]-xs[lo])*(rank-lo)

def variance(values: Iterable[float], sample: bool=False) -> float:
    xs=clean(values)
    if len(xs)<2:
        return 0.0
    m=mean(xs)
    denom=len(xs)-1 if sample else len(xs)
    return sum((x-m)**2 for x in xs)/denom

def stdev(values: Iterable[float], sample: bool=False) -> float:
    return math.sqrt(variance(values,sample=sample))

def mad(values: Iterable[float]) -> float:
    xs=clean(values)
    if not xs:
        return 0.0
    med=median(xs)
    return median([abs(x-med) for x in xs])

def ewma(values: Sequence[float], alpha: float=0.3) -> list[float]:
    if not 0 < alpha <= 1:
        raise ValueError("alpha must be in (0,1]")
    xs=clean(values); out=[]
    cur=None
    for x in xs:
        cur=x if cur is None else alpha*x+(1-alpha)*cur
        out.append(cur)
    return out

def rate(numerator: float, denominator: float) -> float:
    if denominator <= 0:
        return 0.0
    if numerator < 0:
        raise ValueError("numerator cannot be negative")
    return numerator/denominator

def clamp(x: float, lo: float, hi: float) -> float:
    if lo>hi:
        raise ValueError("invalid clamp bounds")
    return max(lo,min(hi,x))

def zscores(values: Iterable[float]) -> list[float]:
    xs=clean(values); sd=stdev(xs)
    if sd==0:
        return [0.0]*len(xs)
    m=mean(xs)
    return [(x-m)/sd for x in xs]

def robust_zscores(values: Iterable[float]) -> list[float]:
    xs=clean(values); med=median(xs); scale=mad(xs)
    if scale==0:
        scale=mean([abs(x-med) for x in xs])
        if scale==0:
            return [0.0]*len(xs)
        return [(x-med)/scale for x in xs]
    return [0.6745*(x-med)/scale for x in xs]

def linear_regression(xs_in: Sequence[float], ys_in: Sequence[float]) -> dict:
    xs=clean(xs_in); ys=clean(ys_in)
    if len(xs)!=len(ys) or len(xs)<2:
        raise ValueError("paired series with at least two points required")
    mx=mean(xs); my=mean(ys)
    denom=sum((x-mx)**2 for x in xs)
    slope=0.0 if denom==0 else sum((x-mx)*(y-my) for x,y in zip(xs,ys))/denom
    intercept=my-slope*mx
    preds=[intercept+slope*x for x in xs]
    ss_res=sum((y-p)**2 for y,p in zip(ys,preds))
    ss_tot=sum((y-my)**2 for y in ys)
    r2=1.0 if ss_tot==0 and ss_res==0 else (0.0 if ss_tot==0 else 1-ss_res/ss_tot)
    return {"slope":slope,"intercept":intercept,"r2":r2,"predictions":preds,
            "residual_stdev":math.sqrt(ss_res/len(xs))}

def summary(values: Iterable[float]) -> dict:
    xs=clean(values)
    if not xs:
        return {"count":0,"mean":0.0,"min":0.0,"max":0.0,"p50":0.0,"p90":0.0,
                "p95":0.0,"p99":0.0,"stdev":0.0}
    return {"count":len(xs),"mean":mean(xs),"min":min(xs),"max":max(xs),
            "p50":percentile(xs,50),"p90":percentile(xs,90),
            "p95":percentile(xs,95),"p99":percentile(xs,99),"stdev":stdev(xs)}

def histogram(values: Iterable[float], buckets: int=10) -> list[dict]:
    if buckets<1 or buckets>100:
        raise ValueError("buckets must be 1..100")
    xs=clean(values)
    if not xs:
        return []
    lo=min(xs); hi=max(xs)
    if lo==hi:
        return [{"lo":lo,"hi":hi,"count":len(xs)}]
    width=(hi-lo)/buckets; counts=[0]*buckets
    for x in xs:
        idx=min(buckets-1,int((x-lo)/width)); counts[idx]+=1
    return [{"lo":lo+i*width,"hi":lo+(i+1)*width,"count":counts[i]} for i in range(buckets)]

def moving_average(values: Sequence[float], window: int) -> list[float]:
    if window<1:
        raise ValueError("window must be positive")
    xs=clean(values); out=[]
    for i in range(len(xs)):
        part=xs[max(0,i-window+1):i+1]; out.append(mean(part))
    return out

def correlation(xs_in: Sequence[float], ys_in: Sequence[float]) -> float:
    xs=clean(xs_in); ys=clean(ys_in)
    if len(xs)!=len(ys) or len(xs)<2:
        raise ValueError("paired series required")
    sx=stdev(xs); sy=stdev(ys)
    if sx==0 or sy==0:
        return 0.0
    mx=mean(xs); my=mean(ys)
    return sum((x-mx)*(y-my) for x,y in zip(xs,ys))/(len(xs)*sx*sy)
