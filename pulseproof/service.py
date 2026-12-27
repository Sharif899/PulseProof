"""Application service joining every PulseProof engine."""
from __future__ import annotations
import csv,io,json
from collections import defaultdict
from datetime import datetime,timedelta,timezone
from . import anomaly,forecast,logs,slo as slo_engine,traces
from .alerts import AlertEngine,dedupe_alerts,group_alerts
from .models import AlertRule,Event,Incident,MetricPoint,SLO,Span
from .stats import summary
from .store import Store

class PulseService:
    def __init__(self,store=None):
        self.store=store or Store(":memory:")
    def ingest_metric(self,data):
        point=MetricPoint.from_dict(data); self.store.add_metric(point); return point.to_dict()
    def ingest_metrics(self,rows):
        if not isinstance(rows,list) or len(rows)>10000: raise ValueError("metric list required")
        points=[MetricPoint.from_dict(r) for r in rows]
        self.store.add_metrics(points); return {"accepted":len(points)}
    def ingest_event(self,data):
        event=Event.from_dict(data); self.store.add_event(event); return event.to_dict()
    def ingest_events(self,rows):
        if not isinstance(rows,list) or len(rows)>10000: raise ValueError("event list required")
        events=[Event.from_dict(r) for r in rows]
        for event in events: self.store.add_event(event)
        return {"accepted":len(events)}
    def create_slo(self,data):
        item=SLO(data.get("service"),data.get("target"),data.get("window_days",30),data.get("name","availability"))
        self.store.upsert_slo(item); return item.to_dict()
    def create_rule(self,data):
        item=AlertRule(data.get("name"),data.get("service"),data.get("metric"),
                       data.get("comparator"),data.get("threshold"),data.get("severity","warning"),
                       data.get("for_seconds",0),data.get("cooldown_seconds",300))
        self.store.upsert_rule(item); return item.to_dict()
    def create_incident(self,data):
        item=Incident(data.get("title"),data.get("service"),data.get("severity","warning"),
                      data.get("status","open"),data.get("started_at"),data.get("resolved_at"),
                      data.get("summary",""))
        ident=self.store.add_incident(item); out=item.to_dict(); out["id"]=ident; return out
    def ingest_span(self,data):
        span=Span(data.get("trace_id"),data.get("span_id"),data.get("service"),
                  data.get("operation"),data.get("start"),data.get("duration_ms"),
                  data.get("parent_id"),data.get("error",False))
        self.store.add_span(span); return span.to_dict()
    def slo_report(self,service=None,now=None):
        reports=[]
        events=self.store.events(limit=50000)
        for item in self.store.slos():
            if service and item.service!=service: continue
            report=slo_engine.evaluate(events,item,now)
            report["multi_window"]=slo_engine.multi_window(events,item,now)
            report["projection"]=slo_engine.exhaustion_projection(events,item,now)
            report["release_gate"]=slo_engine.release_gate(events,item,now)
            report["score"]=slo_engine.score(events,item,now)
            reports.append(report)
        return reports
    def alert_report(self):
        engine=AlertEngine(self.store.rules())
        transitions=dedupe_alerts(engine.evaluate(self.store.metrics(limit=10000)))
        return {"transitions":transitions,"state":engine.snapshot(),
                "groups":group_alerts([t for t in transitions if t["status"]=="firing"])}
    def metric_report(self,service=None,metric=None):
        points=self.store.metrics(service,metric,10000)
        grouped=defaultdict(list)
        for point in points: grouped[(point.service,point.metric)].append(point.value)
        return [{"service":k[0],"metric":k[1],"summary":summary(v),
                 "anomalies":anomaly.spike_summary(v)} for k,v in sorted(grouped.items())]
    def trace_report(self,trace_id=None):
        spans=self.store.spans(trace_id)
        return {"summary":traces.trace_summary(spans),
                "services":traces.service_stats(spans),
                "tree":traces.assemble(spans) if spans else []}
    def log_report(self,text):
        if not isinstance(text,str) or len(text)>2_000_000: raise ValueError("log text too large")
        parsed=logs.parse_lines(text.splitlines())
        return {"analysis":logs.analyse(parsed["records"]),
                "bursts":logs.burst_windows(parsed["records"]),
                "errors":parsed["errors"],"records":parsed["records"][:200]}
    def forecast_report(self,service,metric,capacity=None,horizon=30):
        points=self.store.metrics(service,metric,10000)
        values=[p.value for p in points]
        if len(values)<3: raise ValueError("at least three metric points required")
        result={"linear":forecast.linear_forecast(values,horizon),
                "holt":forecast.holt_forecast(values,horizon)}
        if capacity:
            result["saturation"]=forecast.saturation(values,float(capacity),max(horizon,90))
            result["headroom"]=forecast.headroom(values,float(capacity))
        if len(values)>=10: result["backtest"]=forecast.backtest(values)
        return result
    def dashboard(self,now=None):
        slos=self.slo_report(now=now); alerts=self.alert_report()
        incidents=self.store.incidents()
        open_incidents=[i for i in incidents if i["status"]!="resolved"]
        firing=[t for t in alerts["transitions"] if t["status"]=="firing"]
        health=100.0
        if slos: health=sum(s["score"] for s in slos)/len(slos)
        health=max(0.0,health-len(open_incidents)*5-len(firing)*3)
        return {"generated_at":datetime.now(timezone.utc).isoformat(),
                "health_score":round(health,2),"counts":self.store.counts(),
                "slos":slos,"alerts":alerts,"incidents":incidents,
                "metrics":self.metric_report(),"audit_valid":self.store.verify_audit()}
    def export_json(self):
        return json.dumps(self.dashboard(),indent=2,default=str)
    def export_csv(self):
        output=io.StringIO(); writer=csv.writer(output)
        writer.writerow(["service","slo","target","availability","burn_rate","budget_remaining_fraction","status","score"])
        for row in self.slo_report():
            writer.writerow([row["service"],row["name"],row["target"],row["availability"],
                             row["burn_rate"],row["budget_remaining_fraction"],row["status"],row["score"]])
        return output.getvalue()

def seed_demo(service:PulseService,now=None):
    """Synthetic labelled demo data. Never presented as production telemetry."""
    end=now or datetime.now(timezone.utc)
    services=["checkout","search","payments"]
    for service_name in services:
        service.create_slo({"service":service_name,"target":0.999,"window_days":30})
    service.create_rule({"name":"checkout.latency.high","service":"checkout","metric":"latency_ms",
                         "comparator":">","threshold":800,"severity":"critical","for_seconds":120})
    service.create_rule({"name":"search.cpu.high","service":"search","metric":"cpu_percent",
                         "comparator":">=","threshold":85,"severity":"warning"})
    for day in range(30):
        ts=end-timedelta(days=29-day)
        for idx,name in enumerate(services):
            bad=2 if day<25 else (18 if name=="checkout" else 4)
            service.ingest_event({"service":name,"total":10000,"good":10000-bad,
                                  "timestamp":ts.isoformat(),"latency_ms":180+idx*70+day*2})
            service.ingest_metric({"service":name,"metric":"latency_ms",
                                   "value":220+idx*80+(650 if name=="checkout" and day>=27 else day*3),
                                   "timestamp":ts.isoformat()})
            service.ingest_metric({"service":name,"metric":"cpu_percent",
                                   "value":45+idx*8+day,"timestamp":ts.isoformat()})
    base=end-timedelta(minutes=5)
    spans=[("trace.demo","root","checkout","request",None,920,False),
           ("trace.demo","auth","identity","verify","root",80,False),
           ("trace.demo","pay","payments","charge","root",640,True),
           ("trace.demo","db","payments","write","pay",210,False),
           ("trace.demo","search","search","query","root",130,False)]
    for trace,span,svc,op,parent,duration,error in spans:
        service.ingest_span({"trace_id":trace,"span_id":span,"service":svc,"operation":op,
                             "start":base.isoformat(),"duration_ms":duration,
                             "parent_id":parent,"error":error})
    service.create_incident({"title":"Checkout latency burn investigation","service":"checkout",
                             "severity":"warning","status":"acknowledged",
                             "started_at":(end-timedelta(hours=2)).isoformat(),
                             "summary":"Synthetic demo incident for interface proof."})
    return service.dashboard(now=end)
