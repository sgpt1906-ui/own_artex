import hashlib, json, sys, urllib.request, urllib.error

p = json.load(sys.stdin)
url = p.get("url", "")
headers = dict(p.get("headers") or {})
headers.setdefault("Content-Type", "application/json")
query = {"query": "query IntrospectionQuery { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name } } } } }"}
body = json.dumps(query).encode()
req = urllib.request.Request(url, data=body, headers=headers, method="POST")
result = {"url": url}
try:
    with urllib.request.urlopen(req, timeout=20) as r:
        raw = r.read(2_000_000)
        result["status"] = r.status
        try:
            data = json.loads(raw)
        except Exception:
            result["body_preview"] = raw[:400].decode("utf-8", "replace"); data = None
        if isinstance(data, dict):
            if data.get("errors") and not data.get("data"):
                result["introspection"] = False
                result["errors"] = str(data.get("errors"))[:500]
            elif isinstance(data.get("data"), dict) and data["data"].get("__schema"):
                schema = data["data"]["__schema"]
                q = (schema.get("queryType") or {}).get("name")
                m = (schema.get("mutationType") or {}).get("name")
                types = [t for t in schema.get("types") or [] if t.get("name") and not t["name"].startswith("__")]
                result["introspection"] = True
                result["query_type"] = q
                result["mutation_type"] = m
                result["type_count"] = len(types)
                result["sample_types"] = [t["name"] for t in types[:30]]
            else:
                result["body_preview"] = str(data)[:500]
except urllib.error.HTTPError as e:
    result["status"] = e.code
    result["body_preview"] = e.read(500).decode("utf-8", "replace")
except Exception as e:
    result["error"] = str(e)
print(json.dumps(result, indent=2))
