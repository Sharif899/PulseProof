"""Incident timeline, impact and blameless postmortem generation."""
from __future__ import annotations
from datetime import datetime,timezone
from .models import parse_time

PHASES={"detected","acknowledged","mitigated","resolved","reviewed"}

def timeline(events):
    rows=[]
    for event in events:
        phase=event.get("phase")
        if phase not in PHASES: raise ValueError("invalid phase")
        rows.append({"phase":phase,"timestamp":parse_time(event["timestamp"]),
                     "note":str(event.get("note",""))[:1000],
                     "actor":str(event.get("actor",""))[:100]})
    rows.sort(key=lambda r:r["timestamp"])
    for index,row in enumerate(rows):
        row["timestamp"]=row["timestamp"].isoformat()
        row["elapsed_seconds"]=0 if index==0 else (
            parse_time(row["timestamp"])-parse_time(rows[0]["timestamp"])).total_seconds()
    return rows

def impact(total_requests,failed_requests,started_at,resolved_at,revenue_per_request=None):
    if total_requests<0 or failed_requests<0 or failed_requests>total_requests:
        raise ValueError("invalid request counts")
    start=parse_time(started_at); end=parse_time(resolved_at)
    if end<start: raise ValueError("resolved before start")
    minutes=(end-start).total_seconds()/60
    result={"duration_minutes":minutes,"total_requests":total_requests,
            "failed_requests":failed_requests,
            "failure_rate":failed_requests/total_requests if total_requests else 0.0,
            "requests_per_minute":total_requests/minutes if minutes else 0.0}
    if revenue_per_request is not None:
        if revenue_per_request<0: raise ValueError("revenue cannot be negative")
        result["estimated_revenue_impact"]=failed_requests*revenue_per_request
    return result

def action_items(items):
    rows=[]
    for item in items:
        title=str(item.get("title","")).strip()
        owner=str(item.get("owner","")).strip()
        if not title or not owner: raise ValueError("action title and owner required")
        priority=item.get("priority","medium")
        if priority not in {"low","medium","high","critical"}: raise ValueError("invalid priority")
        rows.append({"title":title[:300],"owner":owner[:100],"priority":priority,
                     "due":parse_time(item["due"]).date().isoformat() if item.get("due") else None,
                     "done":bool(item.get("done",False))})
    order={"critical":0,"high":1,"medium":2,"low":3}
    return sorted(rows,key=lambda r:(r["done"],order[r["priority"]]))

def render_markdown(incident,events,impact_data,actions,lessons):
    lines=[f"# {incident['title']}","",
           f"Service {incident['service']} severity {incident['severity']} status {incident['status']}","",
           "## Summary","",incident.get("summary") or "Summary pending.","",
           "## Impact",""]
    for key,value in impact_data.items():
        lines.append(f"* {key} {value}")
    lines += ["","## Timeline",""]
    for row in timeline(events):
        lines.append(f"* {row['timestamp']} {row['phase']} {row['note']}")
    lines += ["","## Lessons",""]
    lines += [f"* {lesson}" for lesson in lessons]
    lines += ["","## Action items",""]
    for item in action_items(actions):
        mark="x" if item["done"] else " "
        lines.append(f"* [{mark}] {item['title']} owner {item['owner']} priority {item['priority']} due {item['due']}")
    return "\n".join(lines)+"\n"

def mttr(incidents):
    durations=[]
    for incident in incidents:
        if incident.get("resolved_at"):
            durations.append((parse_time(incident["resolved_at"])-
                              parse_time(incident["started_at"])).total_seconds()/60)
    if not durations:
        return {"resolved":0,"mean_minutes":None,"median_minutes":None}
    durations.sort(); mid=len(durations)//2
    median=durations[mid] if len(durations)%2 else (durations[mid-1]+durations[mid])/2
    return {"resolved":len(durations),"mean_minutes":sum(durations)/len(durations),
            "median_minutes":median,"max_minutes":max(durations)}
