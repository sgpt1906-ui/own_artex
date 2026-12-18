import json, re, sys, urllib.request

p = json.load(sys.stdin)
text = p.get("text") or ""
url = p.get("url") or ""
if url:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            text = r.read(3_000_000).decode("utf-8", "replace")
    except Exception as e:
        print(json.dumps({"error": str(e)})); sys.exit(0)

patterns = {
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "aws_secret_key": r"(?i)aws(.{0,20})?(secret|private)?(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]",
    "google_api_key": r"AIza[0-9A-Za-z\-_]{35}",
    "firebase_url": r"[a-z0-9.-]+\.firebaseio\.com",
    "slack_token": r"xox[baprs]-[0-9a-zA-Z-]{10,48}",
    "github_token": r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",
    "stripe_live": r"sk_live_[0-9a-zA-Z]{24,}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
    "bearer": r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{20,}",
    "api_key_param": r"(?i)[?&](api[_-]?key|access[_-]?token|token|client_secret)=[^&#\s]{8,}",
    "internal_host": r"(?i)(?:https?://)?(?:[a-z0-9-]+\.)+(?:internal|corp|local|dev|staging)\b",
    "graphql_endpoint": r"(?i)(?:/graphql|/api/graphql|/v[0-9]+/graphql)\b",
    "email": r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
}
found = {}
for name, pat in patterns.items():
    hits = re.findall(pat, text)
    uniq = []
    for h in hits:
        val = h if isinstance(h, str) else "".join(h)
        if val not in uniq:
            uniq.append(val)
    if uniq:
        found[name] = {"count": len(uniq), "samples": [s[:160] for s in uniq[:5]]}
print(json.dumps({"chars": len(text), "findings": found}, indent=2))
