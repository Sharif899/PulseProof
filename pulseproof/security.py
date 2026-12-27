"""API key hashing, constant time checks and rate limiting."""
from __future__ import annotations
import hashlib,hmac,secrets,threading,time
from collections import defaultdict,deque

def new_api_key(prefix="pp"):
    return f"{prefix}_{secrets.token_urlsafe(32)}"

def hash_key(key,salt=None):
    if not isinstance(key,str) or len(key)<16: raise ValueError("key too short")
    salt=salt or secrets.token_hex(16)
    digest=hashlib.pbkdf2_hmac("sha256",key.encode(),bytes.fromhex(salt),120000).hex()
    return {"salt":salt,"hash":digest,"algorithm":"pbkdf2 sha256","iterations":120000}

def verify_key(key,record):
    if not isinstance(key,str): return False
    candidate=hashlib.pbkdf2_hmac("sha256",key.encode(),
        bytes.fromhex(record["salt"]),max(100000,int(record.get("iterations",120000)))).hex()
    return hmac.compare_digest(candidate,record["hash"])

def sign_payload(payload,secret):
    if len(secret)<16: raise ValueError("secret too short")
    return hmac.new(secret.encode(),payload.encode(),hashlib.sha256).hexdigest()

def verify_signature(payload,secret,signature):
    return hmac.compare_digest(sign_payload(payload,secret),signature)

class RateLimiter:
    def __init__(self,limit=120,window_seconds=60,max_keys=10000):
        if limit<1 or window_seconds<1: raise ValueError("invalid limiter")
        self.limit=limit; self.window=window_seconds; self.max_keys=max_keys
        self.buckets=defaultdict(deque); self.lock=threading.Lock()
    def allow(self,key,now=None):
        current=time.monotonic() if now is None else float(now)
        with self.lock:
            if key not in self.buckets and len(self.buckets)>=self.max_keys:
                self._prune(current)
                if len(self.buckets)>=self.max_keys: return False
            bucket=self.buckets[key]
            while bucket and bucket[0]<=current-self.window: bucket.popleft()
            if len(bucket)>=self.limit: return False
            bucket.append(current); return True
    def remaining(self,key,now=None):
        current=time.monotonic() if now is None else float(now)
        with self.lock:
            bucket=self.buckets.get(key,deque())
            active=sum(1 for ts in bucket if ts>current-self.window)
            return max(0,self.limit-active)
    def _prune(self,current):
        empty=[k for k,v in self.buckets.items()
               if not v or v[-1]<=current-self.window]
        for key in empty: del self.buckets[key]

def mask(value,visible=4):
    text=str(value)
    if len(text)<=visible: return "*" * len(text)
    return "*"*(len(text)-visible)+text[-visible:]
