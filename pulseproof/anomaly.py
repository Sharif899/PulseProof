"""Anomaly detection with robust statistics and change point checks."""
from __future__ import annotations
from .stats import clean,ewma,mean,median,mad,robust_zscores,stdev,zscores

def detect(values,threshold=3.5):
    xs=clean(values); scores=robust_zscores(xs)
    return [{"index":i,"value":x,"score":round(scores[i],4),
             "anomaly":abs(scores[i])>=threshold,
             "direction":"high" if scores[i]>0 else "low" if scores[i]<0 else "flat"}
            for i,x in enumerate(xs)]

def detect_ewma(values,alpha=0.3,threshold=3.0):
    xs=clean(values); smoothed=ewma(xs,alpha)
    residuals=[x-s for x,s in zip(xs,smoothed)]; sd=stdev(residuals)
    rows=[]
    for i,(x,s,r) in enumerate(zip(xs,smoothed,residuals)):
        score=0.0 if sd==0 else r/sd
        rows.append({"index":i,"value":x,"ewma":s,"residual":r,"score":score,
                     "anomaly":abs(score)>=threshold})
    return rows

def seasonal_naive(values,period):
    xs=clean(values)
    if period<1 or len(xs)<=period: raise ValueError("series longer than period required")
    residuals=[xs[i]-xs[i-period] for i in range(period,len(xs))]
    scores=robust_zscores(residuals)
    return [{"index":i+period,"value":xs[i+period],"expected":xs[i],
             "residual":residuals[i],"score":scores[i],"anomaly":abs(scores[i])>=3.5}
            for i in range(len(residuals))]

def change_point(values,min_side=3):
    xs=clean(values)
    if len(xs)<min_side*2: raise ValueError("series too short")
    best=None
    overall_sd=stdev(xs) or 1.0
    for split in range(min_side,len(xs)-min_side+1):
        left=xs[:split]; right=xs[split:]
        delta=abs(mean(right)-mean(left))/overall_sd
        if best is None or delta>best["score"]:
            best={"index":split,"left_mean":mean(left),"right_mean":mean(right),
                  "delta":mean(right)-mean(left),"score":delta}
    best["significant"]=best["score"]>=1.0
    return best

def spike_summary(values):
    rows=detect(values); anomalies=[r for r in rows if r["anomaly"]]
    return {"points":len(rows),"anomalies":len(anomalies),
            "anomaly_rate":len(anomalies)/len(rows) if rows else 0.0,
            "worst":max(anomalies,key=lambda r:abs(r["score"]),default=None),
            "median":median(values) if values else 0.0,
            "mad":mad(values) if values else 0.0}
