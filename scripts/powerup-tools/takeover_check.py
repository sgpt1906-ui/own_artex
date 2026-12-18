import json, subprocess, sys

p = json.load(sys.stdin)
domains = p.get("domains") or []
if isinstance(domains, str):
    domains = [d.strip() for d in domains.replace(",", "\n").splitlines() if d.strip()]
fingerprints = [
    ("github.io", "GitHub Pages takeover"),
    ("herokuapp.com", "Heroku dangling app"),
    ("s3.amazonaws.com", "S3 bucket takeover"),
    ("cloudfront.net", "CloudFront dangling"),
    ("azurewebsites.net", "Azure app service"),
    ("trafficmanager.net", "Azure Traffic Manager"),
    ("fastly.net", "Fastly dangling"),
    ("netlify.app", "Netlify dangling"),
    ("vercel.app", "Vercel dangling"),
    ("pages.dev", "Cloudflare Pages"),
    ("surge.sh", "Surge dangling"),
    ("bitbucket.io", "Bitbucket pages"),
    ("readthedocs.io", "ReadTheDocs"),
    ("zendesk.com", "Zendesk dangling"),
    ("tumblr.com", "Tumblr custom domain"),
    ("wordpress.com", "WordPress custom domain"),
]
out = []
for d in domains:
    try:
        cname = subprocess.run(["dig", "+short", "CNAME", d], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception as e:
        cname = ""
    try:
        ips = subprocess.run(["dig", "+short", "A", d], capture_output=True, text=True, timeout=10).stdout.strip()
    except Exception:
        ips = ""
    hits = [desc for suf, desc in fingerprints if suf in cname.lower()]
    out.append({"domain": d, "cname": cname, "a": ips, "suspicious": bool(hits), "matches": hits})
print(json.dumps({"checks": out}, indent=2))
