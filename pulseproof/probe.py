"""Real HTTP health probes with strict URL and response bounds."""
from __future__ import annotations
import socket,ssl,time,urllib.error,urllib.parse,urllib.request
from dataclasses import dataclass

@dataclass
class ProbeTarget:
    name:str; url:str; timeout:float=5.0; expected_status:int=200; keyword:str|None=None
    def __post_init__(self):
        parsed=urllib.parse.urlparse(self.url)
        if parsed.scheme not in {"http","https"} or not parsed.hostname:
            raise ValueError("http or https URL required")
        if parsed.username or parsed.password: raise ValueError("credentials in URL refused")
        if not 0.1<=self.timeout<=30: raise ValueError("timeout must be 0.1..30")
        if not 100<=self.expected_status<=599: raise ValueError("invalid expected status")

def probe(target:ProbeTarget):
    request=urllib.request.Request(target.url,headers={"User-Agent":"PulseProof/1.0"},method="GET")
    started=time.monotonic(); status=None; body=b""; error=None
    try:
        with urllib.request.urlopen(request,timeout=target.timeout) as response:
            status=response.status; body=response.read(65536)
    except urllib.error.HTTPError as exc:
        status=exc.code; body=exc.read(65536)
    except (urllib.error.URLError,TimeoutError,socket.timeout,ssl.SSLError) as exc:
        error=type(exc).__name__
    elapsed=(time.monotonic()-started)*1000
    keyword_ok=True
    if target.keyword:
        keyword_ok=target.keyword.encode() in body
    ok=status==target.expected_status and keyword_ok and error is None
    return {"name":target.name,"url":target.url,"ok":ok,"status":status,
            "latency_ms":round(elapsed,2),"bytes_read":len(body),
            "keyword_ok":keyword_ok,"error":error}

def probe_many(targets):
    if len(targets)>100: raise ValueError("too many targets")
    results=[probe(t) for t in targets]
    return {"total":len(results),"healthy":sum(1 for r in results if r["ok"]),
            "results":results}

def dns_check(hostname,port=443,timeout=5.0):
    if not hostname or "/" in hostname: raise ValueError("hostname required")
    started=time.monotonic()
    try:
        infos=socket.getaddrinfo(hostname,port,type=socket.SOCK_STREAM)
        addresses=sorted({info[4][0] for info in infos})
        return {"hostname":hostname,"ok":bool(addresses),"addresses":addresses,
                "latency_ms":round((time.monotonic()-started)*1000,2),"error":None}
    except OSError as exc:
        return {"hostname":hostname,"ok":False,"addresses":[],
                "latency_ms":round((time.monotonic()-started)*1000,2),
                "error":type(exc).__name__}

def tls_days(hostname,port=443,timeout=5.0):
    context=ssl.create_default_context()
    with socket.create_connection((hostname,port),timeout=timeout) as sock:
        with context.wrap_socket(sock,server_hostname=hostname) as secure:
            cert=secure.getpeercert()
    expires=ssl.cert_time_to_seconds(cert["notAfter"])
    return {"hostname":hostname,"expires_epoch":expires,
            "days_remaining":(expires-time.time())/86400,
            "subject":cert.get("subject"),"issuer":cert.get("issuer")}
