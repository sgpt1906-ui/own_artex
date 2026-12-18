import json, sys, urllib.request, urllib.error

p = json.load(sys.stdin)
url = p.get("url", "")
headers = dict(p.get("headers") or {})
req = urllib.request.Request(url, headers=headers)
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        text = r.read(5_000_000).decode("utf-8", "replace")
except urllib.error.HTTPError as e:
    text = e.read(2_000_000).decode("utf-8", "replace")
except Exception as e:
    print(json.dumps({"url": url, "error": str(e)})); sys.exit(0)
try:
    spec = json.loads(text)
except Exception:
    # find first JSON object heuristically
    start = text.find("{")
    spec = json.loads(text[start:]) if start >= 0 else {}
paths = spec.get("paths") or {}
base = spec.get("basePath") or ""
servers = [s.get("url", "") for s in (spec.get("servers") or []) if isinstance(s, dict)]
items = []
for path, ops in paths.items():
    if not isinstance(ops, dict):
        continue
    for method, op in ops.items():
        if method.lower() not in ("get", "post", "put", "patch", "delete", "options", "head"):
            continue
        sec = op.get("security", spec.get("security")) if isinstance(op, dict) else None
        items.append({"method": method.upper(), "path": base + path,
                      "summary": (op.get("summary") or op.get("operationId") or "")[:100],
                      "security": sec if sec is not None else "none"})
print(json.dumps({"url": url, "title": str(spec.get("info", {}).get("title", ""))[:120],
                  "base": base, "servers": servers[:5], "endpoint_count": len(items),
                  "endpoints": items[:200]}, indent=2))
