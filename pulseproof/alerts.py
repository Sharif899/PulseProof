"""Stateful alert evaluation with pending, firing and cooldown states."""
from __future__ import annotations
from datetime import datetime,timedelta,timezone
from .models import AlertRule,MetricPoint,parse_time

class AlertEngine:
    def __init__(self,rules=None):
        self.rules={}; self.state={}
        for rule in rules or []: self.add(rule)
    def add(self,rule:AlertRule):
        if rule.name in self.rules: raise ValueError("duplicate rule")
        self.rules[rule.name]=rule
        self.state[rule.name]={"status":"inactive","since":None,"last_fired":None,"value":None}
        return rule
    def remove(self,name):
        if name not in self.rules: raise KeyError(name)
        del self.rules[name]; del self.state[name]
    def evaluate_point(self,point:MetricPoint):
        transitions=[]
        for rule in self.rules.values():
            if rule.service!=point.service or rule.metric!=point.metric: continue
            st=self.state[rule.name]; st["value"]=point.value
            matched=rule.matches(point.value)
            if matched:
                if st["status"]=="inactive":
                    st["status"]="pending"; st["since"]=point.timestamp
                    transitions.append(self._event(rule,"pending",point))
                if st["status"]=="pending" and point.timestamp-st["since"]>=timedelta(seconds=rule.for_seconds):
                    cooldown_ok=(st["last_fired"] is None or
                        point.timestamp-st["last_fired"]>=timedelta(seconds=rule.cooldown_seconds))
                    if cooldown_ok:
                        st["status"]="firing"; st["last_fired"]=point.timestamp
                        transitions.append(self._event(rule,"firing",point))
            else:
                if st["status"] in {"pending","firing"}:
                    transitions.append(self._event(rule,"resolved",point))
                st["status"]="inactive"; st["since"]=None
        return transitions
    def evaluate(self,points):
        out=[]
        for point in sorted(points,key=lambda p:p.timestamp):
            out.extend(self.evaluate_point(point))
        return out
    def snapshot(self):
        return [{"rule":rule.to_dict(),"status":self.state[rule.name]["status"],
                 "value":self.state[rule.name]["value"],
                 "since":self.state[rule.name]["since"].isoformat() if self.state[rule.name]["since"] else None,
                 "last_fired":self.state[rule.name]["last_fired"].isoformat() if self.state[rule.name]["last_fired"] else None}
                for rule in self.rules.values()]
    @staticmethod
    def _event(rule,status,point):
        return {"rule":rule.name,"service":rule.service,"metric":rule.metric,
                "severity":rule.severity,"status":status,"value":point.value,
                "threshold":rule.threshold,"timestamp":point.timestamp.isoformat()}

def dedupe_alerts(alerts):
    seen=set(); out=[]
    for alert in alerts:
        key=(alert.get("rule"),alert.get("service"),alert.get("status"),alert.get("timestamp"))
        if key not in seen:
            seen.add(key); out.append(alert)
    return out

def group_alerts(alerts):
    groups={}
    for alert in alerts:
        key=(alert.get("service"),alert.get("severity"))
        groups.setdefault(key,[]).append(alert)
    return [{"service":k[0],"severity":k[1],"count":len(v),"alerts":v}
            for k,v in sorted(groups.items())]

def escalation(alert,now=None):
    when=parse_time(alert["timestamp"]); current=parse_time(now or datetime.now(timezone.utc))
    age=max(0.0,(current-when).total_seconds())
    if alert.get("status")!="firing": level="none"
    elif age>=3600: level="page secondary"
    elif age>=900: level="page primary"
    else: level="notify"
    return {"age_seconds":age,"level":level}
