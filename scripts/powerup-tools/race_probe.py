import collections, concurrent.futures, json, sys, urllib.request, urllib.error, hashlib

p = json.load(sys.stdin)
url = p.get("url", "")
method = (p.get("method") or "POST").upper()
headers = dict(p.get("headers") or {})
body = p.get("body")
count = int(p.get("count") or 10)
data = body.encode() if isinstance(body, str) else body

def one(_):
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read(100000)
            return [r.status, len(raw), hashlib.sha256(raw).hexdigest()[:10], raw[:80].decode("utf-8", "replace")]
    except urllib.error.HTTPError as e:
        raw = e.read(100000) if hasattr(e, "read") else b""
        return [e.code, len(raw), hashlib.sha256(raw).hexdigest()[:10], raw[:80].decode("utf-8", "replace")]
    except Exception as e:
        return ["ERR", 0, "", str(e)]

with concurrent.futures.ThreadPoolExecutor(max_workers=count) as ex:
    results = list(ex.map(one, range(count)))
summary = collections.Counter((str(r[0]), r[1], r[2]) for r in results)
print(json.dumps({"url": url, "requests": count, "distinct_responses": [
    {"status": k[0], "length": k[1], "sha": k[2], "count": v} for k, v in summary.items()],
    "samples": results[:5]}, indent=2))
