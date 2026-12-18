import hashlib, json, sys, urllib.request, urllib.error

p = json.load(sys.stdin)
url = p.get("url", "")
base_headers = dict(p.get("headers") or {})
extra_headers = p.get("test_headers") or ["X-Forwarded-Host", "X-Forwarded-Scheme", "X-Host", "X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL"]
extra_value = p.get("value") or "cacheprobe-value"
extra_params = p.get("test_params") or ["cb", "utm_source", "cachebuster"]

def fetch(url_, headers=None):
    req = urllib.request.Request(url_, headers=dict(headers or {}), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            raw = r.read(300000)
            return {"status": r.status, "len": len(raw), "sha": hashlib.sha256(raw).hexdigest()[:16],
                    "cache": r.headers.get("X-Cache", ""), "age": r.headers.get("Age", ""),
                    "vary": r.headers.get("Vary", ""), "body": raw[:120].decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        raw = e.read(300000) if hasattr(e, "read") else b""
        return {"status": e.code, "len": len(raw), "sha": hashlib.sha256(raw).hexdigest()[:16],
                "cache": (e.headers or {}).get("X-Cache", ""), "age": (e.headers or {}).get("Age", ""),
                "vary": (e.headers or {}).get("Vary", ""), "body": raw[:120].decode("utf-8", "replace")}
    except Exception as e:
        return {"error": str(e)}

base = fetch(url, base_headers)
diffs = []
for h in extra_headers:
    hd = dict(base_headers); hd[h] = extra_value
    res = fetch(url, hd)
    if res.get("sha") != base.get("sha") or res.get("status") != base.get("status") or res.get("cache") != base.get("cache"):
        diffs.append({"test": "header:" + h, "result": res})
for param in extra_params:
    sep = "&" if "?" in url else "?"
    res = fetch(url + sep + param + "=" + extra_value, base_headers)
    if res.get("sha") != base.get("sha") or res.get("status") != base.get("status") or res.get("cache") != base.get("cache"):
        diffs.append({"test": "param:" + param, "result": res})
print(json.dumps({"url": url, "baseline": base, "differentials": diffs}, indent=2))
