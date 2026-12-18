import hashlib, json, sys, urllib.parse, urllib.request, urllib.error

DEFAULT_PARAMS = [
    "id", "user", "user_id", "account", "account_id", "uid", "token", "access_token",
    "api_key", "key", "secret", "password", "email", "username", "name", "file", "path",
    "url", "redirect", "redirect_uri", "next", "return", "callback", "debug", "test",
    "admin", "role", "is_admin", "internal", "source", "template", "page", "limit",
    "offset", "sort", "order", "filter", "query", "search", "format", "type", "action",
    "method", "_method", "tenant", "org", "company", "workspace", "project", "version",
]

def fetch(url, method, headers, body):
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            raw = r.read(200000)
            return r.status, len(raw), hashlib.sha256(raw).hexdigest()[:12], raw[:160].decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read(200000) if hasattr(e, "read") else b""
        return e.code, len(raw), hashlib.sha256(raw).hexdigest()[:12], raw[:160].decode("utf-8", "replace")
    except Exception as e:
        return None, 0, "", str(e)

p = json.load(sys.stdin)
url = p.get("url", "").strip()
method = (p.get("method") or "GET").upper()
headers = dict(p.get("headers") or {})
params = p.get("params")
if isinstance(params, str):
    params = [x.strip() for x in params.replace(",", "\n").splitlines() if x.strip()]
if not params:
    params = DEFAULT_PARAMS
baseline = fetch(url, method, headers, p.get("body"))
b, blen, bsha, _ = baseline
diffs = []
for name in params[: int(p.get("max_params") or 60)]:
    sep = "&" if "?" in url else "?"
    test_url = url + sep + urllib.parse.quote(name) + "=1"
    r = fetch(test_url, method, headers, p.get("body"))
    if r[0] != b or r[1] != blen or r[2] != bsha:
        diffs.append({"param": name, "status": r[0], "length": r[1], "sha": r[2], "preview": r[3][:120]})
print(json.dumps({"url": url, "baseline": {"status": b, "length": blen, "sha": bsha},
                  "tested": min(len(params), int(p.get("max_params") or 60)),
                  "differentials": diffs[:50]}, indent=2))
