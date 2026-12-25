"""A stand-in for the VirusTotal API, for trying a `--features dev` build without a key or quota.

    python3 tools/mock_vt.py 8099
    VT_TRAY_API=http://127.0.0.1:8099/api/v3

Any key works except one that starts with "bad". A lookup is decided by the first digit of the
SHA-256: 0-5 malicious, 6-7 suspicious, 8-b clean, c-f unknown (so the file is uploaded).
"""
import hashlib, json, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ENGINES = ["BitDefender", "ESET-NOD32", "Kaspersky", "Microsoft", "Sophos", "Fortinet", "GData", "Ikarus", "McAfee",
           "Avast", "AVG", "Emsisoft", "Malwarebytes", "TrendMicro", "ZoneAlarm"]
polls = {}


def report(kind, first):
    bad = {"m": 14, "s": 0, "c": 0}[kind]
    odd = {"m": 2, "s": 3, "c": 0}[kind]
    results = {}
    for i, engine in enumerate(ENGINES):
        category = "malicious" if i < bad else "suspicious" if i < bad + odd else "undetected"
        name = ["Trojan.GenericKD.71034412", "Win32/Agent.AFQV", "HEUR:Trojan.Win32.Generic", "Trojan:Win32/Wacatac.B!ml"][i % 4]
        results[engine] = {"engine_name": engine, "category": category, "result": name if category != "undetected" else None}
    stats = {"malicious": bad, "suspicious": odd, "undetected": 72 - bad - odd - 1, "harmless": 0, "timeout": 1, "failure": 0, "type-unsupported": 4}
    attributes = {"last_analysis_stats": stats, "last_analysis_results": results, "type_description": "Win32 EXE",
                  "country": "US", "as_owner": "Example Networks"}
    if kind == "m":
        attributes["popular_threat_classification"] = {"suggested_threat_label": "trojan.wacatac/agent"}
    return {"data": {"id": first, "attributes": attributes}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def refused(self):
        if self.headers.get("x-apikey", "bad").startswith("bad"):
            self.reply(401, {"error": {"code": "WrongCredentialsError", "message": "Wrong API key"}})
            return True

    def do_GET(self):
        if self.refused():
            return
        path = self.path.removeprefix("/api/v3/")
        time.sleep(0.3)
        if path.startswith("analyses/"):
            polls[path] = polls.get(path, 0) + 1
            if polls[path] < 2:
                return self.reply(200, {"data": {"attributes": {"status": "queued", "stats": {"malicious": 0}, "results": {}}}})
            full = report("c", "x")["data"]["attributes"]
            return self.reply(200, {"data": {"attributes": {"status": "completed", "stats": full["last_analysis_stats"], "results": full["last_analysis_results"]}}})
        kind, _, name = path.partition("/")
        digit = (name if kind != "ip_addresses" else hashlib.sha256(name.encode()).hexdigest())[0]
        if digit in "cdef":
            return self.reply(404, {"error": {"code": "NotFoundError", "message": "not found"}})
        self.reply(200, report("m" if digit in "012345" else "s" if digit in "67" else "c", name))

    def do_POST(self):
        left, digest = int(self.headers.get("Content-Length") or 0), hashlib.sha256()
        while left:
            chunk = self.rfile.read(min(left, 1 << 18))
            left -= len(chunk)
            digest.update(chunk)
            time.sleep(0.02)
        if not self.refused():
            print(self.path, self.headers.get("Content-Type"), flush=True)
            self.reply(200, {"data": {"type": "analysis", "id": digest.hexdigest()[:20] + "=="}})


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
