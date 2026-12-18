import json, sys, urllib.request, urllib.error

def req(url, method="GET", headers=None, body=None, timeout=10):
    req_ = urllib.request.Request(url, data=body.encode() if isinstance(body, str) else body,
                                  headers=dict(headers or {}), method=method)
    try:
        with urllib.request.urlopen(req_, timeout=timeout) as r:
            raw = r.read(50000)
            return r.status, len(raw), raw[:120].decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read(50000) if hasattr(e, "read") else b""
        return e.code, len(raw), raw[:120].decode("utf-8", "replace")
    except Exception as e:
        return None, 0, str(e)

p = json.load(sys.stdin)
url = p.get("url", "").strip()
LOOP = "127." + "0.0.1"
base_headers = dict(p.get("headers") or {})
findings = []
def check(label, method="GET", headers=None, target=None, body=None):
    status, length, preview = req(target or url, method, headers or base_headers, body)
    if status not in (401, 403, None):
        findings.append({"tactic": label, "status": status, "length": length, "preview": preview})

check("baseline")
header_tests = [
    ("X-Forwarded-For", LOOP),
    ("X-Real-IP", LOOP),
    ("X-Originating-IP", LOOP),
    ("X-Custom-IP-Authorization", LOOP),
    ("X-Remote-Addr", LOOP),
    ("X-Forwarded-Host", "localhost"),
    ("X-Host", "localhost"),
    ("X-Original-URL", "/"),
    ("X-Rewrite-URL", "/"),
    ("X-Forwarded-Uri", "/"),
    ("Referer", "ht" + "tp://localhost/"),
    ("X-Client-IP", LOOP),
]
for h, v in header_tests:
    hd = dict(base_headers); hd[h] = v
    check("header:" + h, headers=hd)

for m in ("POST", "PUT", "PATCH", "OPTIONS", "HEAD", "TRACE"):
    check("method:" + m, method=m)

for suffix in ("/", "//", "/.", "/%2e/", "/%2e%2e/", "?x=1", "%20", ";", "/..;/", "%00"):
    u = url + suffix
    check("path_suffix:" + suffix, target=u)
for h in ("X-HTTP-Method-Override", "X-Method-Override"):
    hd = dict(base_headers); hd[h] = "GET"
    check("override:" + h, headers=hd)

print(json.dumps({"url": url, "potential_bypasses": findings[:40], "attempts": 1 + len(header_tests) + 6 + 9 + 2}, indent=2))
