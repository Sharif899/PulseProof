"""Dependency free HTTP API with bounded bodies and security headers."""
from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from urllib.parse import urlparse,parse_qs
from .service import PulseService,seed_demo
from .store import Store

MAX_BODY=2_000_000

def make_handler(service):
    class Handler(BaseHTTPRequestHandler):
        server_version="PulseProof"
        def log_message(self,format,*args): pass
        def _send(self,status,payload,content_type="application/json"):
            body=payload if isinstance(payload,bytes) else (
                payload.encode() if isinstance(payload,str) else json.dumps(payload,default=str).encode())
            self.send_response(status)
            self.send_header("Content-Type",content_type)
            self.send_header("Content-Length",str(len(body)))
            self.send_header("X-Content-Type-Options","nosniff")
            self.send_header("X-Frame-Options","DENY")
            self.send_header("Referrer-Policy","no-referrer")
            self.send_header("Cache-Control","no-store")
            self.end_headers(); self.wfile.write(body)
        def _body(self):
            length=int(self.headers.get("Content-Length","0") or 0)
            if length<0 or length>MAX_BODY: raise ValueError("body too large")
            raw=self.rfile.read(length) if length else b"{}"
            try: return json.loads(raw.decode("utf-8"))
            except Exception as exc: raise ValueError("invalid JSON") from exc
        def do_GET(self):
            parsed=urlparse(self.path); query=parse_qs(parsed.query)
            try:
                if parsed.path=="/health": return self._send(200,{"status":"ok","service":"PulseProof"})
                if parsed.path=="/api/dashboard": return self._send(200,service.dashboard())
                if parsed.path=="/api/slos": return self._send(200,service.slo_report(query.get("service",[None])[0]))
                if parsed.path=="/api/alerts": return self._send(200,service.alert_report())
                if parsed.path=="/api/metrics": return self._send(200,service.metric_report(query.get("service",[None])[0],query.get("metric",[None])[0]))
                if parsed.path=="/api/traces": return self._send(200,service.trace_report(query.get("trace_id",[None])[0]))
                if parsed.path=="/api/incidents": return self._send(200,service.store.incidents())
                if parsed.path=="/api/export.csv": return self._send(200,service.export_csv(),"text/csv")
                return self._send(404,{"error":"not found"})
            except Exception as exc:
                return self._send(400,{"error":str(exc)})
        def do_POST(self):
            parsed=urlparse(self.path)
            try:
                data=self._body()
                routes={
                    "/api/metrics":lambda:service.ingest_metric(data),
                    "/api/metrics/batch":lambda:service.ingest_metrics(data.get("metrics")),
                    "/api/events":lambda:service.ingest_event(data),
                    "/api/events/batch":lambda:service.ingest_events(data.get("events")),
                    "/api/slos":lambda:service.create_slo(data),
                    "/api/rules":lambda:service.create_rule(data),
                    "/api/incidents":lambda:service.create_incident(data),
                    "/api/spans":lambda:service.ingest_span(data),
                    "/api/logs":lambda:service.log_report(data.get("text","")),
                    "/api/forecast":lambda:service.forecast_report(data.get("service"),data.get("metric"),data.get("capacity"),int(data.get("horizon",30))),
                    "/api/demo":lambda:seed_demo(service),
                }
                if parsed.path not in routes: return self._send(404,{"error":"not found"})
                return self._send(201,routes[parsed.path]())
            except Exception as exc:
                return self._send(400,{"error":str(exc)})
        def do_PATCH(self):
            parsed=urlparse(self.path)
            try:
                data=self._body()
                if parsed.path=="/api/incidents":
                    service.store.update_incident(data.get("id"),data.get("status"))
                    return self._send(200,{"updated":True})
                return self._send(404,{"error":"not found"})
            except Exception as exc:
                return self._send(400,{"error":str(exc)})
    return Handler

def serve(host="127.0.0.1",port=8765,db="pulseproof.db"):
    service=PulseService(Store(db))
    server=ThreadingHTTPServer((host,port),make_handler(service))
    print(f"PulseProof listening on http://{host}:{port}")
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
