"""Command line interface for demo, reports, logs and serving."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
from .api import serve
from .service import PulseService,seed_demo
from .store import Store

def main(argv=None):
    parser=argparse.ArgumentParser(prog="pulseproof")
    parser.add_argument("--db",default="pulseproof.db")
    sub=parser.add_subparsers(dest="command",required=True)
    sub.add_parser("demo"); sub.add_parser("dashboard"); sub.add_parser("verify")
    logs=sub.add_parser("logs"); logs.add_argument("path")
    forecast=sub.add_parser("forecast"); forecast.add_argument("service"); forecast.add_argument("metric")
    forecast.add_argument("--capacity",type=float); forecast.add_argument("--horizon",type=int,default=30)
    server=sub.add_parser("serve"); server.add_argument("--host",default="127.0.0.1")
    server.add_argument("--port",type=int,default=8765)
    export=sub.add_parser("export"); export.add_argument("--format",choices=["json","csv"],default="json")
    args=parser.parse_args(argv)
    if args.command=="serve":
        serve(args.host,args.port,args.db); return 0
    service=PulseService(Store(args.db))
    if args.command=="demo": result=seed_demo(service)
    elif args.command=="dashboard": result=service.dashboard()
    elif args.command=="verify": result={"audit_valid":service.store.verify_audit(),"counts":service.store.counts()}
    elif args.command=="logs": result=service.log_report(Path(args.path).read_text(errors="replace"))
    elif args.command=="forecast": result=service.forecast_report(args.service,args.metric,args.capacity,args.horizon)
    elif args.command=="export":
        print(service.export_csv() if args.format=="csv" else service.export_json()); return 0
    else: parser.error("unknown command")
    print(json.dumps(result,indent=2,default=str)); return 0

if __name__=="__main__":
    sys.exit(main())
