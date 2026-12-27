"""Log parsing, secret redaction and pattern mining."""
from __future__ import annotations
import json,re
from collections import Counter,defaultdict
from .models import parse_time

LEVELS={"TRACE","DEBUG","INFO","WARN","WARNING","ERROR","CRITICAL","FATAL"}
SECRET_PATTERNS=[
 (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[^\s]+"),r"\1[REDACTED]"),
 (re.compile(r"(?i)\b(api[_-]?key|password|passwd|secret|token)\s*[:=]\s*[^\s,;]+"),r"\1=[REDACTED]"),
 (re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),"[REDACTED]"),
 (re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),"[REDACTED]"),
 (re.compile(r"\bAKIA[0-9A-Z]{16}\b"),"[REDACTED]"),
 (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",re.S),"[REDACTED]"),
]
EMAIL=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IP=re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID=re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
NUMBER=re.compile(r"\b\d+(?:\.\d+)?\b")
SYSLOG=re.compile(r"^(?P<time>\S+)\s+(?P<host>\S+)\s+(?P<service>[A-Za-z0-9_.-]+)(?:\[\d+\])?:\s*(?P<message>.*)$")
KV=re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")

def redact(text:str)->str:
    if not isinstance(text,str): raise TypeError("text required")
    out=text
    for pattern,repl in SECRET_PATTERNS: out=pattern.sub(repl,out)
    return out

def fingerprint(message:str)->str:
    text=redact(message).lower()
    text=UUID.sub("<uuid>",text); text=EMAIL.sub("<email>",text)
    text=IP.sub("<ip>",text); text=NUMBER.sub("<n>",text)
    return re.sub(r"\s+"," ",text).strip()[:300]

def parse_line(line:str)->dict:
    if not isinstance(line,str) or len(line)>65536: raise ValueError("invalid log line")
    raw=line.strip()
    if not raw: raise ValueError("empty log line")
    if raw.startswith("{"):
        try: data=json.loads(raw)
        except json.JSONDecodeError: data=None
        if isinstance(data,dict):
            level=str(data.get("level",data.get("severity","INFO"))).upper()
            return {"timestamp":_time(data.get("timestamp") or data.get("time")),
                    "level":level if level in LEVELS else "INFO",
                    "service":str(data.get("service",data.get("logger","unknown")))[:128],
                    "message":redact(str(data.get("message",data.get("msg","")))[:4000]),
                    "fields":{str(k):redact(str(v))[:500] for k,v in list(data.items())[:50]
                              if k not in {"timestamp","time","level","severity","service","logger","message","msg"}}}
    match=SYSLOG.match(raw)
    if match:
        msg=match.group("message"); level=_level(msg)
        return {"timestamp":_time(match.group("time")),"level":level,
                "service":match.group("service"),"message":redact(msg[:4000]),
                "fields":{"host":match.group("host")}}
    fields={k:v.strip('"') for k,v in KV.findall(raw)}
    return {"timestamp":_time(fields.get("time") or fields.get("timestamp")),
            "level":_level(raw),"service":fields.get("service","unknown")[:128],
            "message":redact(raw[:4000]),"fields":{k:redact(v) for k,v in fields.items()}}

def _time(value):
    if value is None: return None
    try: return parse_time(value).isoformat()
    except Exception: return None

def _level(text):
    upper=text.upper()
    for level in ("CRITICAL","FATAL","ERROR","WARNING","WARN","DEBUG","TRACE","INFO"):
        if re.search(rf"\b{level}\b",upper): return "WARN" if level=="WARNING" else level
    return "INFO"

def parse_lines(lines):
    records=[]; errors=[]
    for index,line in enumerate(lines):
        if not str(line).strip(): continue
        try: records.append(parse_line(str(line)))
        except Exception as exc: errors.append({"line":index+1,"error":str(exc)})
    return {"records":records,"errors":errors}

def analyse(records):
    levels=Counter(r["level"] for r in records)
    services=Counter(r["service"] for r in records)
    patterns=Counter(fingerprint(r["message"]) for r in records
                     if r["level"] in {"ERROR","CRITICAL","FATAL","WARN"})
    total=len(records); errors=sum(levels[x] for x in ("ERROR","CRITICAL","FATAL"))
    return {"total":total,"levels":dict(levels),"services":dict(services),
            "error_rate":errors/total if total else 0.0,
            "top_patterns":[{"pattern":p,"count":c} for p,c in patterns.most_common(20)]}

def burst_windows(records,window_seconds=60):
    times=[]
    for r in records:
        if r["level"] in {"ERROR","CRITICAL","FATAL"} and r.get("timestamp"):
            times.append(parse_time(r["timestamp"]))
    times.sort(); bursts=[]; left=0
    for right,current in enumerate(times):
        while (current-times[left]).total_seconds()>window_seconds: left+=1
        count=right-left+1
        if count>=5:
            bursts.append({"start":times[left].isoformat(),"end":current.isoformat(),"count":count})
    # collapse overlapping reports keeping the largest count per start
    best={}
    for burst in bursts:
        if burst["start"] not in best or burst["count"]>best[burst["start"]]["count"]:
            best[burst["start"]]=burst
    return list(best.values())
