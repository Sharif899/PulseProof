"""Chaos game day planning and resilience scoring."""
from __future__ import annotations

EXPERIMENTS={
 "latency":{"title":"Inject downstream latency","risk":"medium","guardrail":"Abort when burn rate exceeds 4"},
 "error":{"title":"Inject controlled errors","risk":"high","guardrail":"Abort when customer impact exceeds 1 percent"},
 "cpu":{"title":"Saturate CPU","risk":"medium","guardrail":"Abort when p95 doubles"},
 "dependency":{"title":"Pause one dependency","risk":"high","guardrail":"Keep rollback owner online"},
 "packet":{"title":"Drop network packets","risk":"medium","guardrail":"Limit to one availability zone"},
}

def plan(service,experiment,owner,duration_minutes=30):
    if experiment not in EXPERIMENTS: raise ValueError("unknown experiment")
    if not owner.strip(): raise ValueError("owner required")
    if not 5<=duration_minutes<=240: raise ValueError("duration must be 5..240")
    item=EXPERIMENTS[experiment]
    return {"service":service,"experiment":experiment,"title":item["title"],
            "risk":item["risk"],"owner":owner,"duration_minutes":duration_minutes,
            "guardrail":item["guardrail"],
            "steps":["Confirm SLO budget","Notify on call","Capture baseline",
                     "Inject fault gradually","Watch burn and latency",
                     "Abort on guardrail","Restore and verify","Write findings"]}

def score(result):
    checks={
        "detected":bool(result.get("detected")),
        "alerted":bool(result.get("alerted")),
        "mitigated":bool(result.get("mitigated")),
        "recovered":bool(result.get("recovered")),
        "no_customer_impact":not result.get("customer_impact"),
        "runbook_used":bool(result.get("runbook_used")),
    }
    detection=result.get("detection_minutes")
    recovery=result.get("recovery_minutes")
    points=sum(checks.values())/len(checks)*70
    if detection is not None: points+=max(0,15-min(detection,15))
    if recovery is not None: points+=max(0,15-min(recovery,30)/2)
    return {"score":round(min(100,points),2),"checks":checks,
            "grade":"excellent" if points>=90 else "strong" if points>=75 else
                    "developing" if points>=50 else "weak"}

def readiness(checks):
    required=["owner","rollback","dashboard","alert","budget","communication"]
    missing=[name for name in required if not checks.get(name)]
    return {"ready":not missing,"missing":missing,
            "score":round((len(required)-len(missing))/len(required)*100,2)}
