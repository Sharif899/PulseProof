"""Prometheus text exposition parser and exporter."""
from __future__ import annotations
import re
from .models import MetricPoint,check_name,parse_time
LINE=re.compile(r'^([A-Za-z_:][A-Za-z0-9_:]*)(\{[^}]*\})?\s+([-+0-9.eE]+|NaN|[+-]Inf)(?:\s+(\d+))?$')
LABEL=re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:\\.|[^"\\])*)"')

def parse_labels(text):
    labels={}
    if not text: return labels
    inner=text[1:-1].strip()
    if not inner: return labels
    pos=0
    for match in LABEL.finditer(inner):
        labels[match.group(1)]=match.group(2).replace(r'\"','"').replace(r"\\","\\")
        pos=match.end()
    return labels

def parse(text,service,default_time=None):
    if len(text)>2_000_000: raise ValueError("exposition too large")
    service=check_name(service,"service"); points=[]; types={}; helps={}
    for number,raw in enumerate(text.splitlines(),1):
        line=raw.strip()
        if not line: continue
        if line.startswith("# HELP "):
            parts=line[7:].split(None,1)
            if len(parts)==2: helps[parts[0]]=parts[1]
            continue
        if line.startswith("# TYPE "):
            parts=line[7:].split()
            if len(parts)==2: types[parts[0]]=parts[1]
            continue
        if line.startswith("#"): continue
        match=LINE.match(line)
        if not match: raise ValueError(f"invalid exposition line {number}")
        metric,labels,value,timestamp=match.groups()
        if value in {"NaN","+Inf","-Inf","Inf"}: continue
        when=parse_time(int(timestamp)/1000) if timestamp else parse_time(default_time or __import__("datetime").datetime.now(__import__("datetime").timezone.utc))
        points.append(MetricPoint(service,metric,float(value),when,parse_labels(labels)))
    return {"points":points,"types":types,"help":helps}

def escape_label(value):
    return str(value).replace("\\","\\\\").replace('"','\\"').replace("\n","\\n")

def export(points):
    lines=[]
    for point in sorted(points,key=lambda p:(p.metric,p.service)):
        labels=dict(point.labels); labels["service"]=point.service
        rendered=",".join(f'{k}="{escape_label(v)}"' for k,v in sorted(labels.items()))
        millis=int(point.timestamp.timestamp()*1000)
        lines.append(f"{point.metric}{{{rendered}}} {point.value} {millis}")
    return "\n".join(lines)+("\n" if lines else "")

def summarise(points):
    grouped={}
    for point in points:
        grouped.setdefault(point.metric,[]).append(point.value)
    return {name:{"count":len(values),"min":min(values),"max":max(values),
                  "mean":sum(values)/len(values)} for name,values in grouped.items()}
