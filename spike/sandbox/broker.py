#!/usr/bin/env python3
"""Observation relay (spike). Records each incoming request and forwards it unchanged upstream.
The log keeps only the path, header names, and a (shortened) hash of auth header values. Tokens are never printed.
The upstream host is fixed (argument); it is never derived from the request."""
import hashlib, http.client, os, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UPSTREAM = sys.argv[1]            # e.g. api.anthropic.com
PORT = int(sys.argv[2])           # e.g. 18889
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te",
       "trailers", "transfer-encoding", "upgrade", "host", "content-length"}

# Swap mode: enabled via environment variables. Tokens are read from files and never logged.
REAL_FILE = os.environ.get("ASB_REAL_TOKEN_FILE")     # real access token (host only)
DUMMY_FILE = os.environ.get("ASB_DUMMY_TOKEN_FILE")   # dummy handed to the VM (for matching)
ALLOW = [x for x in os.environ.get("ASB_ALLOW_PATHS", "").split(",") if x]  # deny by default

def h8(v):  # never keep the value itself
    return hashlib.sha256(v.encode()).hexdigest()[:8]

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_any(self):
        t0 = time.time()
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else None
        names = [k for k in self.headers.keys()]
        auth = self.headers.get("Authorization") or self.headers.get("x-api-key") or ""
        print(f"REQ {self.command} {self.path.split('?')[0]} auth#{h8(auth) if auth else '-'} "
              f"len={n} headers={','.join(sorted(k.lower() for k in names))}", flush=True)
        hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP}
        if REAL_FILE:
            path = self.path.split("?")[0]
            if not any(path == a or path.startswith(a.rstrip("*")) and a.endswith("*") for a in ALLOW):
                return self._deny(404, f"path not allowed: {path}")
            dummy = open(DUMMY_FILE).read().strip()
            if self.headers.get("Authorization") != "Bearer " + dummy:
                return self._deny(403, "dummy token mismatch")
            hdrs["Authorization"] = "Bearer " + open(REAL_FILE).read().strip()
        c = http.client.HTTPSConnection(UPSTREAM, timeout=300)
        c.request(self.command, self.path, body=body, headers=hdrs)
        r = c.getresponse()
        print(f"  RES {r.status} ctype={r.getheader('content-type')} first-byte={time.time()-t0:.2f}s", flush=True)
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() not in HOP and k.lower() != "content-encoding" or k.lower() == "content-encoding":
                if k.lower() not in HOP: self.send_header(k, v)
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        i = 0
        while True:
            chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
            if not chunk: break
            self.wfile.write(f"{len(chunk):x}\r\n".encode() + chunk + b"\r\n"); self.wfile.flush()
            i += 1
            if i <= 3: print(f"  chunk#{i} {len(chunk)}B t+{time.time()-t0:.2f}s", flush=True)
        self.wfile.write(b"0\r\n\r\n"); self.wfile.flush()
        print(f"  DONE chunks={i} total={time.time()-t0:.2f}s", flush=True)
    def _deny(self, code, msg):
        print(f"  DENY {code} {msg}", flush=True)
        b = (msg + "\n").encode()
        self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_any

if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), H).serve_forever()
