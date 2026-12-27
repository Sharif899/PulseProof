"""Validated domain models. No silent coercion of unsafe shapes."""
from __future__ import annotations
import math,re
from dataclasses import dataclass,field,asdict
from datetime import datetime,timezone

NAME=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}$")
SEVERITIES={"info","warning","critical"}
STATUSES={"open","acknowledged","mitigated","resolved"}

def parse_time(value):
    if isinstance(value,datetime):
        dt=value
    elif isinstance(value,(int,float)) and not isinstance(value,bool):
        if not math.isfinite(float(value)) or value<0 or value>4102444800:
            raise ValueError("timestamp out of range")
        dt=datetime.fromtimestamp(float(value),tz=timezone.utc)
    elif isinstance(value,str):
        text=value.strip().replace("Z","+00:00")
        try: dt=datetime.fromisoformat(text)
        except ValueError as exc: raise ValueError("invalid timestamp") from exc
    else:
        raise TypeError("timestamp required")
    if dt.tzinfo is None:
        dt=dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def check_name(value,label="name"):
    if not isinstance(value,str) or not NAME.match(value.strip()):
        raise ValueError(f"invalid {label}")
    return value.strip()

def check_number(value,label,minimum=None,maximum=None):
    if isinstance(value,bool) or not isinstance(value,(int,float)):
        raise TypeError(f"{label} must be numeric")
    x=float(value)
    if not math.isfinite(x): raise ValueError(f"{label} must be finite")
    if minimum is not None and x<minimum: raise ValueError(f"{label} below minimum")
    if maximum is not None and x>maximum: raise ValueError(f"{label} above maximum")
    return x

def check_labels(value):
    if value is None: return {}
    if not isinstance(value,dict) or len(value)>32: raise ValueError("labels must be a small object")
    out={}
    for k,v in value.items():
        key=check_name(str(k),"label key")
        if not isinstance(v,(str,int,float,bool)): raise ValueError("label value must be scalar")
        text=str(v)
        if len(text)>256: raise ValueError("label value too long")
        out[key]=text
    return out

@dataclass
class MetricPoint:
    service:str; metric:str; value:float; timestamp:datetime; labels:dict=field(default_factory=dict)
    def __post_init__(self):
        self.service=check_name(self.service,"service"); self.metric=check_name(self.metric,"metric")
        self.value=check_number(self.value,"value"); self.timestamp=parse_time(self.timestamp)
        self.labels=check_labels(self.labels)
    @classmethod
    def from_dict(cls,data):
        if not isinstance(data,dict): raise TypeError("metric object required")
        return cls(data.get("service"),data.get("metric"),data.get("value"),
                   data.get("timestamp"),data.get("labels",{}))
    def to_dict(self):
        d=asdict(self); d["timestamp"]=self.timestamp.isoformat(); return d

@dataclass
class Event:
    service:str; total:int; good:int; timestamp:datetime; latency_ms:float|None=None
    def __post_init__(self):
        self.service=check_name(self.service,"service")
        if isinstance(self.total,bool) or not isinstance(self.total,int) or self.total<0:
            raise ValueError("total must be a nonnegative integer")
        if isinstance(self.good,bool) or not isinstance(self.good,int) or not 0<=self.good<=self.total:
            raise ValueError("good must be between zero and total")
        self.timestamp=parse_time(self.timestamp)
        if self.latency_ms is not None:
            self.latency_ms=check_number(self.latency_ms,"latency_ms",0,3600000)
    @property
    def bad(self): return self.total-self.good
    @classmethod
    def from_dict(cls,data):
        return cls(data.get("service"),data.get("total"),data.get("good"),
                   data.get("timestamp"),data.get("latency_ms"))
    def to_dict(self):
        d=asdict(self); d["timestamp"]=self.timestamp.isoformat(); d["bad"]=self.bad; return d

@dataclass
class SLO:
    service:str; target:float; window_days:int=30; name:str="availability"
    def __post_init__(self):
        self.service=check_name(self.service,"service"); self.name=check_name(self.name,"slo name")
        self.target=check_number(self.target,"target",0.5,0.999999)
        if isinstance(self.window_days,bool) or not isinstance(self.window_days,int) or not 1<=self.window_days<=365:
            raise ValueError("window_days must be 1..365")
    @property
    def allowed_error_rate(self): return 1-self.target
    def to_dict(self): return asdict(self)

@dataclass
class AlertRule:
    name:str; service:str; metric:str; comparator:str; threshold:float
    severity:str="warning"; for_seconds:int=0; cooldown_seconds:int=300
    def __post_init__(self):
        self.name=check_name(self.name,"rule name"); self.service=check_name(self.service,"service")
        self.metric=check_name(self.metric,"metric")
        if self.comparator not in {">",">=","<","<=","==","!="}: raise ValueError("invalid comparator")
        self.threshold=check_number(self.threshold,"threshold")
        if self.severity not in SEVERITIES: raise ValueError("invalid severity")
        for label,val in (("for_seconds",self.for_seconds),("cooldown_seconds",self.cooldown_seconds)):
            if isinstance(val,bool) or not isinstance(val,int) or not 0<=val<=86400:
                raise ValueError(f"{label} must be 0..86400")
    def matches(self,value):
        v=check_number(value,"value")
        return {">":v>self.threshold,">=":v>=self.threshold,"<":v<self.threshold,
                "<=":v<=self.threshold,"==":v==self.threshold,"!=":v!=self.threshold}[self.comparator]
    def to_dict(self): return asdict(self)

@dataclass
class Incident:
    title:str; service:str; severity:str="warning"; status:str="open"
    started_at:datetime|None=None; resolved_at:datetime|None=None; summary:str=""
    def __post_init__(self):
        if not isinstance(self.title,str) or not 3<=len(self.title.strip())<=200:
            raise ValueError("title length must be 3..200")
        self.title=self.title.strip(); self.service=check_name(self.service,"service")
        if self.severity not in SEVERITIES: raise ValueError("invalid severity")
        if self.status not in STATUSES: raise ValueError("invalid status")
        self.started_at=parse_time(self.started_at or datetime.now(timezone.utc))
        if self.resolved_at is not None:
            self.resolved_at=parse_time(self.resolved_at)
            if self.resolved_at<self.started_at: raise ValueError("resolved before start")
        if not isinstance(self.summary,str) or len(self.summary)>4000:
            raise ValueError("summary too long")
    @property
    def duration_seconds(self):
        end=self.resolved_at or datetime.now(timezone.utc)
        return max(0.0,(end-self.started_at).total_seconds())
    def to_dict(self):
        d=asdict(self); d["started_at"]=self.started_at.isoformat()
        d["resolved_at"]=self.resolved_at.isoformat() if self.resolved_at else None
        d["duration_seconds"]=self.duration_seconds; return d

@dataclass
class Span:
    trace_id:str; span_id:str; service:str; operation:str
    start:datetime; duration_ms:float; parent_id:str|None=None; error:bool=False
    def __post_init__(self):
        self.trace_id=check_name(self.trace_id,"trace id"); self.span_id=check_name(self.span_id,"span id")
        self.service=check_name(self.service,"service"); self.operation=check_name(self.operation,"operation")
        self.start=parse_time(self.start); self.duration_ms=check_number(self.duration_ms,"duration_ms",0,3600000)
        if self.parent_id is not None: self.parent_id=check_name(self.parent_id,"parent id")
        if not isinstance(self.error,bool): raise TypeError("error must be boolean")
    @property
    def end(self):
        from datetime import timedelta
        return self.start+timedelta(milliseconds=self.duration_ms)
    def to_dict(self):
        d=asdict(self); d["start"]=self.start.isoformat(); d["end"]=self.end.isoformat(); return d
