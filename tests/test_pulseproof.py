import json,math,threading,unittest,urllib.request
from datetime import datetime,timedelta,timezone
from http.server import ThreadingHTTPServer
from pulseproof import anomaly,forecast,logs,traces
from pulseproof.alerts import AlertEngine,dedupe_alerts,group_alerts,escalation
from pulseproof.api import make_handler
from pulseproof.models import AlertRule,Event,Incident,MetricPoint,SLO,Span,parse_time
from pulseproof.service import PulseService,seed_demo
from pulseproof.slo import burn_rate,evaluate,multi_window,release_gate,required_good,score
from pulseproof.stats import *
from pulseproof.store import Store

NOW=datetime(2026,12,27,tzinfo=timezone.utc)

class StatsTests(unittest.TestCase):
    def test_mean_median(self): self.assertEqual(mean([1,2,3]),2); self.assertEqual(median([3,1,2]),2)
    def test_percentiles(self): self.assertEqual(percentile([0,100],95),95); self.assertEqual(percentile([],99),0)
    def test_variance(self): self.assertAlmostEqual(stdev([2,4,4,4,5,5,7,9]),2)
    def test_rejects_bool_nan(self):
        with self.assertRaises(TypeError): clean([True])
        with self.assertRaises(ValueError): clean([math.nan])
    def test_ewma(self): self.assertEqual(ewma([10,20],.5),[10,15])
    def test_regression(self):
        r=linear_regression([0,1,2],[1,3,5]); self.assertEqual(r["slope"],2); self.assertEqual(r["r2"],1)
    def test_histogram(self): self.assertEqual(sum(x["count"] for x in histogram(range(100))),100)
    def test_correlation(self): self.assertAlmostEqual(correlation([1,2,3],[2,4,6]),1)
    def test_summary(self): self.assertEqual(summary([1,2,3])["p50"],2)
    def test_moving(self): self.assertEqual(moving_average([1,3,5],2),[1,2,4])

class ModelTests(unittest.TestCase):
    def test_metric(self): self.assertEqual(MetricPoint("api","latency",12,NOW).value,12)
    def test_metric_bad_name(self):
        with self.assertRaises(ValueError): MetricPoint("bad name","x",1,NOW)
    def test_event_bad_good(self):
        with self.assertRaises(ValueError): Event("api",10,11,NOW)
    def test_slo_target(self):
        with self.assertRaises(ValueError): SLO("api",0.2)
    def test_rule_match(self): self.assertTrue(AlertRule("r","api","cpu",">=",90).matches(90))
    def test_incident_duration(self):
        i=Incident("Outage review","api",started_at=NOW,resolved_at=NOW+timedelta(minutes=5))
        self.assertEqual(i.duration_seconds,300)
    def test_parse_z(self): self.assertEqual(parse_time("2026-12-27T00:00:00Z"),NOW)
    def test_span_end(self): self.assertEqual(Span("t","s","api","op",NOW,1000).end,NOW+timedelta(seconds=1))

class SloTests(unittest.TestCase):
    def setUp(self):
        self.slo=SLO("api",0.99,30)
        self.events=[Event("api",10000,9950,NOW,200),Event("api",10000,9990,NOW-timedelta(days=1),100)]
    def test_evaluate(self):
        r=evaluate(self.events,self.slo,NOW); self.assertEqual(r["total"],20000); self.assertEqual(r["bad"],60)
    def test_burn(self): self.assertAlmostEqual(burn_rate(self.events,self.slo,1,NOW)["burn_rate"],0.5)
    def test_multi(self): self.assertIn("windows",multi_window(self.events,self.slo,NOW))
    def test_required(self): self.assertEqual(required_good(101,.99),100)
    def test_gate(self): self.assertIn("allowed",release_gate(self.events,self.slo,NOW))
    def test_score_range(self): self.assertTrue(0<=score(self.events,self.slo,NOW)<=100)
    def test_no_data(self): self.assertEqual(evaluate([],self.slo,NOW)["status"],"no data")

class AlertTests(unittest.TestCase):
    def test_pending_firing_resolved(self):
        engine=AlertEngine([AlertRule("cpu.high","api","cpu",">",90,"critical",60,0)])
        rows=engine.evaluate([MetricPoint("api","cpu",95,NOW),
                              MetricPoint("api","cpu",96,NOW+timedelta(seconds=61)),
                              MetricPoint("api","cpu",50,NOW+timedelta(seconds=90))])
        self.assertEqual([r["status"] for r in rows],["pending","firing","resolved"])
    def test_cooldown(self):
        engine=AlertEngine([AlertRule("cpu.high","api","cpu",">",90,"warning",0,3600)])
        rows=engine.evaluate([MetricPoint("api","cpu",95,NOW),MetricPoint("api","cpu",50,NOW+timedelta(seconds=1)),
                              MetricPoint("api","cpu",95,NOW+timedelta(seconds=2))])
        self.assertEqual(sum(r["status"]=="firing" for r in rows),1)
    def test_dedupe_group(self):
        rows=[{"rule":"r","service":"api","status":"firing","severity":"critical","timestamp":NOW.isoformat()}]*2
        self.assertEqual(len(dedupe_alerts(rows)),1); self.assertEqual(group_alerts(rows)[0]["count"],2)
    def test_escalation(self):
        self.assertEqual(escalation({"status":"firing","timestamp":NOW.isoformat()},NOW+timedelta(hours=2))["level"],"page secondary")

class LogTests(unittest.TestCase):
    def test_json(self): self.assertEqual(logs.parse_line('{"level":"ERROR","service":"api","message":"boom"}')["level"],"ERROR")
    def test_redact(self): self.assertNotIn("secretvalue",logs.redact("token=secretvalue"))
    def test_bearer(self): self.assertNotIn("abc123",logs.redact("Authorization: Bearer abc123"))
    def test_fingerprint(self): self.assertIn("<n>",logs.fingerprint("user 123 failed"))
    def test_analyse(self):
        rows=logs.parse_lines(["ERROR api failed","INFO api ok"])["records"]
        self.assertEqual(logs.analyse(rows)["error_rate"],.5)
    def test_syslog(self):
        row=logs.parse_line("2026-12-27T00:00:00Z host api[12]: ERROR failed")
        self.assertEqual(row["service"],"api")

class TraceTests(unittest.TestCase):
    def setUp(self):
        self.spans=[Span("t","root","api","request",NOW,500),
                    Span("t","db","db","query",NOW,300,"root"),
                    Span("t","cache","cache","get",NOW,50,"root")]
    def test_tree(self): self.assertEqual(len(traces.assemble(self.spans)[0]["children"]),2)
    def test_critical(self): self.assertEqual(traces.critical_path(self.spans)[1]["service"],"db")
    def test_stats(self): self.assertEqual(traces.service_stats(self.spans)[0]["service"],"api")
    def test_dependencies(self): self.assertEqual(len(traces.dependencies(self.spans)),2)
    def test_cycle(self):
        spans=[Span("t","a","api","x",NOW,1,"b"),Span("t","b","api","y",NOW,1,"a")]
        with self.assertRaises(ValueError): traces.assemble(spans)

class ForecastAnomalyTests(unittest.TestCase):
    def test_anomaly(self): self.assertTrue(anomaly.detect([10]*20+[100])[-1]["anomaly"])
    def test_change(self): self.assertEqual(anomaly.change_point([1]*10+[10]*10)["index"],10)
    def test_linear(self): self.assertAlmostEqual(forecast.linear_forecast([1,2,3,4],2)["points"][0]["value"],5)
    def test_holt(self): self.assertEqual(len(forecast.holt_forecast([1,2,3,4],3)["points"]),3)
    def test_saturation(self): self.assertIsNotNone(forecast.saturation([50,60,70,80],100)["days_to_saturation"])
    def test_backtest(self): self.assertIn("mae",forecast.backtest(list(range(20))))

class ServiceTests(unittest.TestCase):
    def setUp(self): self.service=PulseService(Store(":memory:"))
    def test_demo(self):
        result=seed_demo(self.service,NOW)
        self.assertEqual(result["counts"]["events"],90); self.assertTrue(result["audit_valid"])
    def test_dashboard(self):
        seed_demo(self.service,NOW); self.assertGreater(self.service.dashboard(NOW)["health_score"],0)
    def test_csv(self):
        seed_demo(self.service,NOW); self.assertIn("checkout",self.service.export_csv())
    def test_forecast(self):
        seed_demo(self.service,NOW)
        self.assertIn("saturation",self.service.forecast_report("search","cpu_percent",100))
    def test_logs(self): self.assertEqual(self.service.log_report("ERROR api token=secret")["analysis"]["error_rate"],1)
    def test_store_prune(self):
        self.service.ingest_metric({"service":"api","metric":"cpu","value":1,"timestamp":NOW.isoformat()})
        self.assertEqual(self.service.store.prune(NOW+timedelta(days=1))["metrics"],1)
    def test_incident_update(self):
        seed_demo(self.service,NOW); ident=self.service.store.incidents()[0]["id"]
        self.service.store.update_incident(ident,"resolved")
        self.assertEqual(self.service.store.incidents()[0]["status"],"resolved")

class ApiTests(unittest.TestCase):
    def test_real_http(self):
        service=PulseService(Store(":memory:")); seed_demo(service,NOW)
        server=ThreadingHTTPServer(("127.0.0.1",0),make_handler(service))
        thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
        try:
            port=server.server_address[1]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health",timeout=5) as response:
                self.assertEqual(json.loads(response.read())["status"],"ok")
            req=urllib.request.Request(f"http://127.0.0.1:{port}/api/metrics",
                data=json.dumps({"service":"api","metric":"cpu","value":42,"timestamp":NOW.isoformat()}).encode(),
                headers={"Content-Type":"application/json"},method="POST")
            with urllib.request.urlopen(req,timeout=5) as response:
                self.assertEqual(response.status,201)
        finally:
            server.shutdown(); server.server_close()

if __name__=="__main__": unittest.main()

class ExtraEngineTests(unittest.TestCase):
    def test_prometheus_roundtrip(self):
        from pulseproof import prometheus
        parsed=prometheus.parse('# TYPE cpu gauge\ncpu{host="a"} 42 1766793600000\n',"api")
        self.assertEqual(parsed["points"][0].value,42)
        self.assertIn("cpu",prometheus.export(parsed["points"]))
    def test_queueing(self):
        from pulseproof import queueing
        self.assertTrue(queueing.mm1(8,10)["stable"])
        self.assertFalse(queueing.mm1(10,10)["stable"])
        self.assertGreater(queueing.erlang_c(8,10,2)["wait_probability"],0)
    def test_security(self):
        from pulseproof import security
        key=security.new_api_key(); record=security.hash_key(key)
        self.assertTrue(security.verify_key(key,record))
        self.assertFalse(security.verify_key(key+"x",record))
        limiter=security.RateLimiter(2,60)
        self.assertTrue(limiter.allow("a",0)); self.assertTrue(limiter.allow("a",1))
        self.assertFalse(limiter.allow("a",2))
    def test_postmortem(self):
        from pulseproof import postmortem
        result=postmortem.impact(1000,25,NOW,NOW+timedelta(minutes=10))
        self.assertEqual(result["failure_rate"],0.025)
        text=postmortem.render_markdown(
            {"title":"API outage","service":"api","severity":"critical","status":"resolved","summary":"Database saturation."},
            [{"phase":"detected","timestamp":NOW.isoformat(),"note":"Alert fired"}],
            result,[{"title":"Add index","owner":"Sherif","priority":"high"}],"Capacity alerts need earlier thresholds.")
        self.assertIn("Add index",text)
    def test_probe_validation(self):
        from pulseproof.probe import ProbeTarget
        with self.assertRaises(ValueError): ProbeTarget("bad","file:///etc/passwd")

class PlatformTests(unittest.TestCase):
    def test_downsample(self):
        from pulseproof import downsample
        points=[MetricPoint("api","cpu",i,NOW+timedelta(seconds=i*60)) for i in range(10)]
        self.assertEqual(sum(r["count"] for r in downsample.bucketize(points,300)),10)
    def test_topology(self):
        from pulseproof import topology
        edges=[{"from":"web","to":"api"},{"from":"api","to":"db"}]
        self.assertEqual(topology.blast_radius(edges,"db"),["api","web"])
        self.assertEqual(topology.shortest_path(edges,"web","db"),["web","api","db"])
    def test_gameday(self):
        from pulseproof import gameday
        self.assertTrue(gameday.readiness({"owner":1,"rollback":1,"dashboard":1,"alert":1,"budget":1,"communication":1})["ready"])
        self.assertGreater(gameday.score({"detected":1,"alerted":1,"mitigated":1,"recovered":1,"runbook_used":1,"detection_minutes":2,"recovery_minutes":10})["score"],80)
    def test_cost(self):
        from pulseproof import cost
        self.assertEqual(cost.metric_cost(100,1440,2)["points_per_day"],144000)
        self.assertEqual(cost.cardinality([{"host":"a"},{"host":"b"}])["series"],2)
