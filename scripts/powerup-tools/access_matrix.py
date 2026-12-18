import hashlib, json, sys, urllib.request, urllib.error

def send(url, method="GET", headers=None, body=None, timeout=15):
    headers = dict(headers or {})
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(200000)
            return r.status, len(raw), hashlib.sha256(raw).hexdigest()[:12], dict(r.headers), raw[:200].decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read(200000) if hasattr(e, "read") else b""
        return e.code, len(raw), hashlib.sha256(raw).hexdigest()[:12], dict(e.headers or {}), raw[:200].decode("utf-8", "replace")
    except Exception as e:
        return None, 0, "", {}, str(e)

p = json.load(sys.stdin)
url = p.get("url", "")
requests_spec = p.get("requests")
if not requests_spec and url:
    requests_spec = [{"label": "baseline", "headers": p.get("headers") or {}}]
rows = []
for spec in requests_spec or []:
    label = spec.get("label", "request")
    method = (spec.get("method") or p.get("method") or "GET").upper()
    hdrs = dict(p.get("headers") or {})
    hdrs.update(spec.get("headers") or {})
    body = spec.get("body", p.get("body"))
    status, length, digest, rh, preview = send(url, method, hdrs, body, int(p.get("timeout") or 15))
    rows.append({"label": label, "status": status, "length": length, "sha": digest,
                 "server": rh.get("Server", ""), "location": rh.get("Location", ""), "preview": preview[:120]})
print(json.dumps({"url": url, "matrix": rows}, indent=2))
