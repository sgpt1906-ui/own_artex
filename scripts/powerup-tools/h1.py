import base64, json, os, sys, urllib.parse, urllib.request, urllib.error

# Credentials come from container env (GitHub repo secrets passed through .env).
USER = os.environ.get("HACKERONE_API_USERNAME", "")
TOKEN = os.environ.get("HACKERONE_API_TOKEN", "")
API = "ht" + "tps://api.hacker" + "one.com/v1/hackers"

def call(method, path, params=None, payload=None):
    url = API + path
    if params:
        url += "?" + urllib.parse.urlencode(params, doseq=True)
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Accept": "application/json", "Content-Type": "application/json"}
    auth = base64.b64encode((USER + ":" + TOKEN).encode()).decode()
    headers["Authorization"] = "Basic " + auth
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read(2_000_000).decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read(500_000).decode("utf-8", "replace") if hasattr(e, "read") else ""
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {"raw": raw[:400]}
        return e.code, body
    except Exception as e:
        return None, {"error": str(e)}

def scope_match(target, identifier):
    target = (target or "").lower().strip()
    ident = (identifier or "").lower().strip()
    ident = ident.replace("*.", "")
    if ident.startswith("*"):
        ident = ident.lstrip("*.^")
    if not ident:
        return False
    return target == ident or target.endswith("." + ident) or ident in target

p = json.load(sys.stdin)
action = (p.get("action") or "me").strip().lower()
handle = (p.get("handle") or p.get("program") or "").strip()
out = {"action": action, "credentials_configured": bool(USER and TOKEN)}
if not (USER and TOKEN):
    out["error"] = "HACKERONE_API_USERNAME / HACKERONE_API_TOKEN are not set in the container environment"
    print(json.dumps(out, indent=2)); sys.exit(0)

if action == "me":
    code, body = call("GET", "/me")
    out.update(status=code, profile=(body.get("data", {}).get("attributes") if isinstance(body, dict) else body))
elif action in ("programs", "list_programs"):
    code, body = call("GET", "/programs", {"page[size]": 100})
    out["status"] = code
    if isinstance(body, dict) and isinstance(body.get("data"), list):
        out["programs"] = [
            {"handle": (d.get("attributes") or {}).get("handle"),
             "name": (d.get("attributes") or {}).get("name"),
             "state": (d.get("attributes") or {}).get("state")}
            for d in body["data"] if isinstance(d, dict)
        ]
    else:
        out["body"] = body if code != 200 else str(body)[:1000]
elif action == "program":
    if not handle:
        out["error"] = "handle required"
    else:
        code, body = call("GET", "/programs/" + urllib.parse.quote(handle))
        out["status"] = code
        attrs = body.get("data", {}).get("attributes") if isinstance(body, dict) else None
        if attrs:
            out["program"] = {
                "handle": attrs.get("handle"), "name": attrs.get("name"),
                "state": attrs.get("state"),
                "policy_excerpt": (attrs.get("policy") or "")[:6000],
                "submission_requirements": attrs.get("submission_requirements"),
                "structured_scopes_count": len(((body.get("data") or {}).get("relationships") or {}).get("structured_scopes", {}).get("data") or []),
            }
        else:
            out["body"] = body
elif action in ("scopes", "structured_scopes"):
    if not handle:
        out["error"] = "handle required"
    else:
        code, body = call("GET", "/programs/" + urllib.parse.quote(handle) + "/structured_scopes", {"page[size]": 100})
        out["status"] = code
        scopes = []
        for d in (body.get("data") if isinstance(body, dict) else []) or []:
            a = d.get("attributes") or {}
            scopes.append({
                "id": d.get("id"),
                "asset_type": a.get("asset_type"),
                "asset_identifier": a.get("asset_identifier"),
                "eligible_for_bounty": a.get("eligible_for_bounty"),
                "eligible_for_submission": a.get("eligible_for_submission"),
                "max_severity": a.get("max_severity"),
                "instruction": (a.get("instruction") or "")[:500],
            })
        out["scope_count"] = len(scopes)
        out["scopes"] = scopes[:200]
elif action in ("scope_check", "check_scope"):
    target = (p.get("target") or p.get("asset") or "").strip().lower()
    if not handle or not target:
        out["error"] = "handle and target required"
    else:
        code, body = call("GET", "/programs/" + urllib.parse.quote(handle) + "/structured_scopes", {"page[size]": 100})
        out["status"] = code
        matches = []
        for d in (body.get("data") if isinstance(body, dict) else []) or []:
            a = d.get("attributes") or {}
            ident = a.get("asset_identifier") or ""
            if scope_match(target, ident):
                matches.append({"id": d.get("id"), "asset_identifier": ident,
                                "asset_type": a.get("asset_type"),
                                "eligible_for_bounty": a.get("eligible_for_bounty"),
                                "eligible_for_submission": a.get("eligible_for_submission"),
                                "instruction": (a.get("instruction") or "")[:500]})
        out["target"] = target
        out["in_scope"] = bool(matches)
        out["matches"] = matches
        out["note"] = "Always double-check policy exclusions and program rules before testing or reporting."
elif action == "policy":
    if not handle:
        out["error"] = "handle required"
    else:
        code, body = call("GET", "/programs/" + urllib.parse.quote(handle) + "/policy_versions", {"page[size]": 1})
        out["status"] = code
        data = body.get("data") if isinstance(body, dict) else None
        if data:
            out["policy"] = (data[0].get("attributes") or {}).get("policy", "")
        else:
            out["body"] = body
elif action in ("my_reports", "reports"):
    code, body = call("GET", "/me/reports", {"page[size]": 100})
    out["status"] = code
    if isinstance(body, dict) and isinstance(body.get("data"), list):
        out["reports"] = [
            {"id": d.get("id"), "title": (d.get("attributes") or {}).get("title"),
             "state": (d.get("attributes") or {}).get("state"),
             "severity": (d.get("attributes") or {}).get("severity_rating"),
             "created_at": (d.get("attributes") or {}).get("created_at")}
            for d in body["data"]
        ]
    else:
        out["body"] = body
elif action == "hacktivity":
    qs = p.get("query") or ""
    params = {"page[size]": int(p.get("limit") or 25)}
    if qs:
        params["queryString"] = qs
    code, body = call("GET", "/hacktivity", params)
    out["status"] = code
    if isinstance(body, dict) and isinstance(body.get("data"), list):
        out["results"] = []
        for d in body["data"]:
            a = d.get("attributes") or {}
            rel = d.get("relationships") or {}
            prog = ((rel.get("program") or {}).get("data") or {}).get("attributes") or {}
            out["results"].append({"id": d.get("id"), "title": a.get("title"), "program": prog.get("handle"),
                                   "severity": a.get("severity_rating"), "cwe": a.get("cwe"),
                                   "substate": a.get("substate"), "disclosed_at": a.get("disclosed_at")})
    else:
        out["body"] = body
elif action == "submit":
    attrs = {
        "team_handle": handle or p.get("team_handle"),
        "title": p.get("title"),
        "vulnerability_information": p.get("vulnerability_information") or p.get("body"),
        "impact": p.get("impact"),
    }
    if p.get("severity_rating"):
        attrs["severity_rating"] = p.get("severity_rating")
    if p.get("weakness_id") is not None:
        attrs["weakness_id"] = p.get("weakness_id")
    if p.get("structured_scope_id") is not None:
        attrs["structured_scope_id"] = p.get("structured_scope_id")
    attributes = {k: v for k, v in attrs.items() if v not in (None, "")}
    payload = {"data": {"type": "report", "attributes": attributes}}
    if not p.get("confirm") or str(p.get("confirm")).upper() not in ("YES", "TRUE", "SUBMIT", "1"):
        out["dry_run"] = True
        out["note"] = "Not submitted. Re-run with confirm=true only after human review."
        out["payload"] = payload
    else:
        code, body = call("POST", "/reports", payload=payload)
        out["status"] = code
        out["response"] = body if code != 200 else {"report_id": body.get("data", {}).get("id"), "url": body.get("data", {}).get("attributes", {}).get("url")}
else:
    out["error"] = "unknown action; use me|programs|program|policy|scopes|scope_check|my_reports|hacktivity|submit"
print(json.dumps(out, indent=2, default=str))
