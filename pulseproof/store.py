"""SQLite persistence with WAL, bounded queries and hash chained audit."""
from __future__ import annotations
import hashlib,json,os,sqlite3,threading
from datetime import datetime,timezone
from .models import AlertRule,Event,Incident,MetricPoint,SLO,Span,parse_time

SCHEMA="""
CREATE TABLE IF NOT EXISTS metrics(id INTEGER PRIMARY KEY,service TEXT,metric TEXT,value REAL,ts TEXT,labels TEXT);
CREATE INDEX IF NOT EXISTS idx_metrics ON metrics(service,metric,ts);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY,service TEXT,total INTEGER,good INTEGER,ts TEXT,latency REAL);
CREATE INDEX IF NOT EXISTS idx_events ON events(service,ts);
CREATE TABLE IF NOT EXISTS slos(service TEXT,name TEXT,target REAL,window_days INTEGER,PRIMARY KEY(service,name));
CREATE TABLE IF NOT EXISTS rules(name TEXT PRIMARY KEY,service TEXT,metric TEXT,comparator TEXT,threshold REAL,severity TEXT,for_seconds INTEGER,cooldown_seconds INTEGER);
CREATE TABLE IF NOT EXISTS incidents(id INTEGER PRIMARY KEY,title TEXT,service TEXT,severity TEXT,status TEXT,started TEXT,resolved TEXT,summary TEXT);
CREATE TABLE IF NOT EXISTS spans(trace_id TEXT,span_id TEXT PRIMARY KEY,service TEXT,operation TEXT,start TEXT,duration REAL,parent TEXT,error INTEGER);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,ts TEXT,action TEXT,payload TEXT,prev TEXT,hash TEXT);
"""

class Store:
    def __init__(self,path="pulseproof.db"):
        self.path=path; self.lock=threading.RLock()
        self.conn=sqlite3.connect(path,check_same_thread=False)
        self.conn.row_factory=sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.executescript(SCHEMA); self.conn.commit()
            if path!=":memory:":
                try: os.chmod(path,0o600)
                except OSError: pass
    def close(self):
        with self.lock: self.conn.close()
    def _audit(self,action,payload):
        row=self.conn.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev=row["hash"] if row else "0"*64
        ts=datetime.now(timezone.utc).isoformat()
        body=json.dumps(payload,sort_keys=True,default=str)
        digest=hashlib.sha256(f"{prev}|{ts}|{action}|{body}".encode()).hexdigest()
        self.conn.execute("INSERT INTO audit(ts,action,payload,prev,hash) VALUES(?,?,?,?,?)",
                          (ts,action,body,prev,digest))
        return digest
    def verify_audit(self):
        prev="0"*64
        for row in self.conn.execute("SELECT * FROM audit ORDER BY id"):
            expected=hashlib.sha256(f"{prev}|{row['ts']}|{row['action']}|{row['payload']}".encode()).hexdigest()
            if row["prev"]!=prev or row["hash"]!=expected: return False
            prev=row["hash"]
        return True
    def add_metric(self,point:MetricPoint):
        with self.lock:
            cur=self.conn.execute("INSERT INTO metrics(service,metric,value,ts,labels) VALUES(?,?,?,?,?)",
                (point.service,point.metric,point.value,point.timestamp.isoformat(),
                 json.dumps(point.labels,sort_keys=True)))
            self._audit("metric.add",point.to_dict()); self.conn.commit(); return cur.lastrowid
    def add_metrics(self,points):
        if len(points)>10000: raise ValueError("batch too large")
        return [self.add_metric(p) for p in points]
    def metrics(self,service=None,metric=None,limit=1000):
        limit=max(1,min(int(limit),10000)); sql="SELECT * FROM metrics WHERE 1=1"; args=[]
        if service: sql+=" AND service=?"; args.append(service)
        if metric: sql+=" AND metric=?"; args.append(metric)
        sql+=" ORDER BY ts DESC LIMIT ?"; args.append(limit)
        rows=self.conn.execute(sql,args).fetchall()
        return [MetricPoint(r["service"],r["metric"],r["value"],r["ts"],json.loads(r["labels"]))
                for r in reversed(rows)]
    def add_event(self,event:Event):
        with self.lock:
            cur=self.conn.execute("INSERT INTO events(service,total,good,ts,latency) VALUES(?,?,?,?,?)",
                (event.service,event.total,event.good,event.timestamp.isoformat(),event.latency_ms))
            self._audit("event.add",event.to_dict()); self.conn.commit(); return cur.lastrowid
    def events(self,service=None,limit=10000):
        limit=max(1,min(int(limit),50000)); sql="SELECT * FROM events WHERE 1=1"; args=[]
        if service: sql+=" AND service=?"; args.append(service)
        sql+=" ORDER BY ts DESC LIMIT ?"; args.append(limit)
        rows=self.conn.execute(sql,args).fetchall()
        return [Event(r["service"],r["total"],r["good"],r["ts"],r["latency"]) for r in reversed(rows)]
    def upsert_slo(self,slo:SLO):
        with self.lock:
            self.conn.execute("INSERT INTO slos VALUES(?,?,?,?) ON CONFLICT(service,name) DO UPDATE SET target=excluded.target,window_days=excluded.window_days",
                              (slo.service,slo.name,slo.target,slo.window_days))
            self._audit("slo.upsert",slo.to_dict()); self.conn.commit(); return slo
    def slos(self):
        return [SLO(r["service"],r["target"],r["window_days"],r["name"])
                for r in self.conn.execute("SELECT * FROM slos ORDER BY service,name")]
    def upsert_rule(self,rule:AlertRule):
        with self.lock:
            self.conn.execute("INSERT INTO rules VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(name) DO UPDATE SET service=excluded.service,metric=excluded.metric,comparator=excluded.comparator,threshold=excluded.threshold,severity=excluded.severity,for_seconds=excluded.for_seconds,cooldown_seconds=excluded.cooldown_seconds",
                (rule.name,rule.service,rule.metric,rule.comparator,rule.threshold,rule.severity,rule.for_seconds,rule.cooldown_seconds))
            self._audit("rule.upsert",rule.to_dict()); self.conn.commit(); return rule
    def rules(self):
        return [AlertRule(r["name"],r["service"],r["metric"],r["comparator"],r["threshold"],
                          r["severity"],r["for_seconds"],r["cooldown_seconds"])
                for r in self.conn.execute("SELECT * FROM rules ORDER BY name")]
    def add_incident(self,incident:Incident):
        with self.lock:
            cur=self.conn.execute("INSERT INTO incidents(title,service,severity,status,started,resolved,summary) VALUES(?,?,?,?,?,?,?)",
                (incident.title,incident.service,incident.severity,incident.status,
                 incident.started_at.isoformat(),
                 incident.resolved_at.isoformat() if incident.resolved_at else None,incident.summary))
            self._audit("incident.add",incident.to_dict()); self.conn.commit(); return cur.lastrowid
    def incidents(self,limit=200):
        rows=self.conn.execute("SELECT * FROM incidents ORDER BY started DESC LIMIT ?",
                               (max(1,min(int(limit),1000)),)).fetchall()
        out=[]
        for r in rows:
            item=Incident(r["title"],r["service"],r["severity"],r["status"],r["started"],r["resolved"],r["summary"])
            data=item.to_dict(); data["id"]=r["id"]; out.append(data)
        return out
    def update_incident(self,incident_id,status):
        if status not in {"open","acknowledged","mitigated","resolved"}: raise ValueError("invalid status")
        resolved=datetime.now(timezone.utc).isoformat() if status=="resolved" else None
        with self.lock:
            cur=self.conn.execute("UPDATE incidents SET status=?,resolved=COALESCE(?,resolved) WHERE id=?",
                                  (status,resolved,int(incident_id)))
            if cur.rowcount==0: raise KeyError(incident_id)
            self._audit("incident.update",{"id":incident_id,"status":status}); self.conn.commit()
    def add_span(self,span:Span):
        with self.lock:
            self.conn.execute("INSERT INTO spans VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(span_id) DO UPDATE SET duration=excluded.duration,error=excluded.error",
                (span.trace_id,span.span_id,span.service,span.operation,span.start.isoformat(),
                 span.duration_ms,span.parent_id,int(span.error)))
            self._audit("span.add",span.to_dict()); self.conn.commit(); return span.span_id
    def spans(self,trace_id=None,limit=5000):
        sql="SELECT * FROM spans WHERE 1=1"; args=[]
        if trace_id: sql+=" AND trace_id=?"; args.append(trace_id)
        sql+=" ORDER BY start LIMIT ?"; args.append(max(1,min(int(limit),20000)))
        return [Span(r["trace_id"],r["span_id"],r["service"],r["operation"],r["start"],
                     r["duration"],r["parent"],bool(r["error"]))
                for r in self.conn.execute(sql,args)]
    def counts(self):
        tables=["metrics","events","slos","rules","incidents","spans","audit"]
        return {t:self.conn.execute(f"SELECT COUNT(*) c FROM {t}").fetchone()["c"] for t in tables}
    def prune(self,before):
        cutoff=parse_time(before).isoformat()
        with self.lock:
            a=self.conn.execute("DELETE FROM metrics WHERE ts<?",(cutoff,)).rowcount
            b=self.conn.execute("DELETE FROM events WHERE ts<?",(cutoff,)).rowcount
            self._audit("prune",{"before":cutoff,"metrics":a,"events":b}); self.conn.commit()
            return {"metrics":a,"events":b}
