import base64, ipaddress, json, os, re, sys, urllib.parse, urllib.request, urllib.error
from datetime import datetime, timezone

# Credentials come from container env (GitHub repo secrets passed through .env).
USER = os.environ.get("HACKERONE_API_USERNAME", "")
TOKEN = os.environ.get("HACKERONE_API_TOKEN", "")
API = "ht" + "tps://api.hacker" + "one.com/v1/hackers"
STATE_DIR = os.environ.get("H1_STATE_DIR", "/app/data/h1_work")
MAX_PAGES = 10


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


def paged_get(path, params=None, max_pages=MAX_PAGES):
    params = dict(params or {})
    size = int(params.get("page[size]", 100))
    params["page[size]"] = size
    rows = []
    last_body = {}
    for page in range(1, max_pages + 1):
        params["page[number]"] = page
        code, body = call("GET", path, params)
        if code != 200 or not isinstance(body, dict) or not isinstance(body.get("data"), list):
            return code, body, rows
        data = body["data"]
        rows.extend(data)
        last_body = body
        if len(data) < size:
            break
    return 200, last_body, rows


def _parse_target(raw):
    raw = (raw or "").strip()
    if "://" not in raw:
        raw = "http://" + raw
    u = urllib.parse.urlparse(raw)
    host = (u.hostname or "").rstrip(".").lower()
    try:
        port = u.port
    except ValueError:
        port = None
    return {"host": host, "port": port, "path": u.path or "/"}


def _host_matches(host, ident_host):
    host = (host or "").rstrip(".").lower()
    ident_host = (ident_host or "").rstrip(".").lower()
    if not host or not ident_host:
        return False
    if ident_host.startswith("*."):
        base = ident_host[2:]
        return host.endswith("." + base)
    return host == ident_host or host.endswith("." + ident_host)


def _match_scope(target_raw, identifier, asset_type):
    t = _parse_target(target_raw)
    ident = (identifier or "").strip()
    if not ident:
        return None
    # IP / CIDR scope entries
    try:
        ip = ipaddress.ip_address(t["host"])
        if "/" in ident:
            net = ipaddress.ip_network(ident, strict=False)
            if ip in net:
                return f"ip in {ident}"
        else:
            if ip == ipaddress.ip_address(ident):
                return f"ip equals {ident}"
    except Exception:
        pass
    if "://" in ident or "/" in ident:
        if "://" not in ident:
            ident = "http://" + ident
        u = urllib.parse.urlparse(ident)
        ih = (u.hostname or "").rstrip(".").lower()
        if not _host_matches(t["host"], ih):
            return None
        if u.path and u.path != "/":
            if not (t["path"] == u.path or t["path"].startswith(u.path.rstrip("/") + "/") or t["path"].startswith(u.path)):
                return None
        return f"url match {ih}{u.path or '/'}"
    # Bare domain / wildcard domain identifier
    if "*" in ident and "/" not in ident:
        ident_host = ident.lower()
        if _host_matches(t["host"], ident_host):
            return f"wildcard domain match {ident_host}"
        return None
    if _host_matches(t["host"], ident):
        return f"domain match {ident}"
    return None


def _state_path(name):
    safe = "_".join(re.sub(r"[^A-Za-z0-9_.-]", "_", part) for part in name.split("/"))
    return os.path.join(STATE_DIR, safe) if "/" not in name else os.path.join(STATE_DIR, *[re.sub(r"[^A-Za-z0-9_.-]", "_", p) for p in name.split("/")])


def _load_state(name):
    try:
        with open(_state_path(name), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _save_state(name, obj):
    path = _state_path(name)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True, default=str)
    os.replace(tmp, path)
    return path


def _diff_maps(prev, curr, fields, key_name):
    added = [curr[k] for k in sorted(set(curr) - set(prev))]
    removed = [prev[k] for k in sorted(set(prev) - set(curr))]
    changed = []
    for k in sorted(set(prev) & set(curr)):
        changes = {}
        for field in fields:
            if prev[k].get(field) != curr[k].get(field):
                changes[field] = {"old": prev[k].get(field), "new": curr[k].get(field)}
        if changes:
            item = dict(curr[k])
            item["_diff_key"] = k
            item["_changes"] = changes
            changed.append(item)
    return {"added": added, "removed": removed, "changed": changed}


def _now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _scope_rows(handle):
    return paged_get(f"/programs/{urllib.parse.quote(handle)}/structured_scopes", {"page[size]": 100})


def _scope_dict(d):
    a = d.get("attributes") or {}
    return {
        "id": d.get("id"),
        "asset_type": a.get("asset_type"),
        "asset_identifier": a.get("asset_identifier"),
        "eligible_for_bounty": a.get("eligible_for_bounty"),
        "eligible_for_submission": a.get("eligible_for_submission"),
        "max_severity": a.get("max_severity"),
        "instruction": (a.get("instruction") or "")[:500],
    }


def _validate_report(p):
    errors = []
    warnings = []
    required = {"title": "report title", "vulnerability_information": "report body/steps", "impact": "impact statement"}
    for key, label in required.items():
        if not str(p.get(key) or "").strip():
            errors.append(f"missing {label} ({key})")
    body = str(p.get("vulnerability_information") or p.get("body") or "")
    if body and len(body.strip()) < 120:
        errors.append("report body is too short to be reproducible (minimum 120 characters)")
    if re.search(r"(?i)\b(TBD|TODO|FIXME|insert here|placeholder)\b", body):
        warnings.append("report body contains placeholder-like text; replace it with concrete values")
    severity = str(p.get("severity_rating") or "").strip().lower()
    if severity and severity not in ("none", "low", "medium", "high", "critical"):
        errors.append("severity_rating must be none|low|medium|high|critical")
    if not severity:
        warnings.append("severity_rating not provided; H1 will ask or assign one")
    if p.get("weakness_id") is not None:
        try:
            int(p.get("weakness_id"))
        except Exception:
            errors.append("weakness_id must be an integer H1 weakness/CWE id")
    if p.get("structured_scope_id") is not None:
        try:
            int(p.get("structured_scope_id"))
        except Exception:
            errors.append("structured_scope_id must be an integer")
    if re.search(r"(?im)^\s*(authorization|cookie)\s*:\s*(?!\[?redacted\]?|\*{3,})\S{12,}", body):
        warnings.append("possible unredacted Authorization/Cookie header in report body; redact tokens while keeping repro steps")
    handle = (p.get("handle") or p.get("program") or p.get("team_handle") or "").strip()
    scope_id = p.get("structured_scope_id")
    if handle and scope_id is not None:
        code, _, rows = _scope_rows(handle)
        if code != 200:
            warnings.append(f"could not fetch structured scopes for {handle} (HTTP {code})")
        else:
            found = None
            for d in rows:
                if str(d.get("id")) == str(scope_id):
                    found = _scope_dict(d)
                    break
            if not found:
                errors.append(f"structured_scope_id {scope_id} does not belong to program {handle}")
            elif found.get("eligible_for_submission") is False:
                errors.append(f"structured_scope_id {scope_id} is not eligible for submission")
    return {
        "valid": not errors,
        "errors": errors,
        "warnings": warnings,
        "checklist": {
            "title": bool(str(p.get("title") or "").strip()),
            "steps": len(body.strip()) >= 120,
            "impact": bool(str(p.get("impact") or "").strip()),
            "severity": severity in ("none", "low", "medium", "high", "critical"),
            "scope_id": scope_id is not None,
            "weakness_id": p.get("weakness_id") is not None,
        },
    }


p = json.load(sys.stdin)
action = (p.get("action") or "me").strip().lower()
handle = (p.get("handle") or p.get("program") or p.get("team_handle") or "").strip()
out = {"action": action, "credentials_configured": bool(USER and TOKEN)}
if not (USER and TOKEN):
    out["error"] = "HACKERONE_API_USERNAME / HACKERONE_API_TOKEN are not set in the container environment"
    print(json.dumps(out, indent=2)); sys.exit(0)

if action == "me":
    code, body = call("GET", "/me")
    out.update(status=code, profile=(body.get("data", {}).get("attributes") if isinstance(body, dict) else body))
elif action in ("programs", "list_programs"):
    code, body, rows = paged_get("/programs", {"page[size]": 100})
    out["status"] = code
    out["programs"] = [
        {"handle": (d.get("attributes") or {}).get("handle"),
         "name": (d.get("attributes") or {}).get("name"),
         "state": (d.get("attributes") or {}).get("state")}
        for d in rows if isinstance(d, dict)
    ]
    if code != 200:
        out["body"] = body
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
        code, body, rows = _scope_rows(handle)
        out["status"] = code
        scopes = [_scope_dict(d) for d in rows if isinstance(d, dict)]
        out["scope_count"] = len(scopes)
        out["scopes"] = scopes
        if code != 200:
            out["body"] = body
elif action in ("scope_check", "check_scope"):
    target = (p.get("target") or p.get("asset") or "").strip().lower()
    if not handle or not target:
        out["error"] = "handle and target required"
    else:
        code, body, rows = _scope_rows(handle)
        out["status"] = code
        matches = []
        for d in rows:
            if not isinstance(d, dict):
                continue
            a = d.get("attributes") or {}
            reason = _match_scope(target, a.get("asset_identifier") or "", a.get("asset_type") or "")
            if reason:
                item = _scope_dict(d)
                item["match_reason"] = reason
                matches.append(item)
        out["target"] = target
        out["in_scope"] = bool(matches)
        out["eligible_in_scope"] = any(m.get("eligible_for_submission") is not False for m in matches)
        out["matches"] = matches
        out["note"] = "Matches are based on structured scopes only. Always read program policy exclusions/instructions before testing or reporting."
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
        pcode, pbody = call("GET", "/programs/" + urllib.parse.quote(handle))
        if pcode == 200 and isinstance(pbody, dict):
            pattrs = ((pbody.get("data") or {}).get("attributes") or {})
            out["submission_requirements"] = pattrs.get("submission_requirements")
elif action in ("my_reports", "reports"):
    code, body, rows = paged_get("/me/reports", {"page[size]": 100})
    out["status"] = code
    out["reports"] = [
        {"id": d.get("id"), "title": (d.get("attributes") or {}).get("title"),
         "state": (d.get("attributes") or {}).get("state"),
         "severity": (d.get("attributes") or {}).get("severity_rating"),
         "created_at": (d.get("attributes") or {}).get("created_at"),
         "url": (d.get("attributes") or {}).get("url")}
        for d in rows if isinstance(d, dict)
    ]
    if code != 200:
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
                                   "substate": a.get("substate"), "disclosed_at": a.get("disclosed_at"),
                                   "bounty_amount": a.get("bounty_amount")})
    else:
        out["body"] = body
elif action in ("validate", "validate_submission", "validate_report"):
    out["validation"] = _validate_report(p)
elif action in ("scope_diff", "scope_changes"):
    if not handle:
        out["error"] = "handle required"
    else:
        code, body, rows = _scope_rows(handle)
        out["status"] = code
        if code != 200:
            out["body"] = body
        else:
            curr = {}
            for idx, d in enumerate(rows):
                if not isinstance(d, dict):
                    continue
                item = _scope_dict(d)
                key = str(item.get("id") or item.get("asset_identifier") or idx)
                curr[key] = item
            snap_name = "scope_snapshots/" + handle + ".json"
            prev_doc = _load_state(snap_name)
            first = not isinstance(prev_doc, dict) or not isinstance(prev_doc.get("scopes"), dict)
            prev = {} if first else prev_doc["scopes"]
            diff = _diff_maps(prev, curr, ["asset_identifier", "asset_type", "eligible_for_bounty",
                                           "eligible_for_submission", "max_severity", "instruction"], "id")
            out["handle"] = handle
            out["first_snapshot"] = first
            out["scope_count"] = len(curr)
            out["added"] = diff["added"]
            out["removed"] = diff["removed"]
            out["changed"] = diff["changed"]
            out["changes_count"] = len(diff["added"]) + len(diff["removed"]) + len(diff["changed"])
            try:
                out["state_file"] = _save_state(snap_name, {"handle": handle, "fetched_at": _now_utc(), "scopes": curr})
            except Exception as e:
                out["state_save_warning"] = str(e)
            if first:
                out["note"] = "first scope snapshot saved; subsequent calls report added/removed/changed scope entries"
elif action in ("sync_reports", "sync_report_states"):
    code, body, rows = paged_get("/me/reports", {"page[size]": 100})
    out["status"] = code
    if code != 200:
        out["body"] = body
    else:
        curr = {}
        for d in rows:
            if not isinstance(d, dict):
                continue
            a = d.get("attributes") or {}
            rid = str(d.get("id"))
            curr[rid] = {
                "id": d.get("id"), "title": a.get("title"), "state": a.get("state"),
                "severity": a.get("severity_rating"), "created_at": a.get("created_at"),
                "url": a.get("url"),
            }
        prev_doc = _load_state("reports_state.json")
        first = not isinstance(prev_doc, dict) or not isinstance(prev_doc.get("reports"), dict)
        prev = {} if first else prev_doc["reports"]
        diff = _diff_maps(prev, curr, ["title", "state", "severity", "url"], "id")
        out["first_snapshot"] = first
        out["report_count"] = len(curr)
        out["new_reports"] = diff["added"]
        out["changed_reports"] = diff["changed"]
        out["missing_from_list"] = diff["removed"]
        counts = {}
        for r in curr.values():
            st = str(r.get("state") or "unknown")
            counts[st] = counts.get(st, 0) + 1
        out["state_counts"] = counts
        try:
            out["state_file"] = _save_state("reports_state.json", {"fetched_at": _now_utc(), "reports": curr})
        except Exception as e:
            out["state_save_warning"] = str(e)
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
    validation = _validate_report(p)
    out["validation"] = validation
    if not p.get("confirm") or str(p.get("confirm")).upper() not in ("YES", "TRUE", "SUBMIT", "1"):
        out["dry_run"] = True
        out["note"] = "Not submitted. Re-run with confirm=true only after human review."
        out["payload"] = payload
    elif not validation["valid"] and not p.get("force"):
        out["dry_run"] = True
        out["error"] = "validation_failed: fix validation.errors before submitting (or pass force=true to override intentionally)"
        out["payload"] = payload
    else:
        code, body = call("POST", "/reports", payload=payload)
        out["status"] = code
        out["submitted"] = code in (200, 201)
        out["response"] = body if code not in (200, 201) else {
            "report_id": body.get("data", {}).get("id"),
            "url": body.get("data", {}).get("attributes", {}).get("url"),
        }
else:
    out["error"] = "unknown action; use me|programs|program|policy|scopes|scope_check|scope_diff|my_reports|sync_reports|hacktivity|validate|submit"
print(json.dumps(out, indent=2, default=str))
