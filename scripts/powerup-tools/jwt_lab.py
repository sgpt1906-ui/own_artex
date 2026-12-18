import base64, hashlib, hmac, json, sys

def b64u_dec(s):
    s = s + "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)

def b64u_enc(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def decode_part(p):
    try:
        return json.loads(b64u_dec(p).decode("utf-8", "replace"))
    except Exception:
        try:
            return b64u_dec(p).decode("utf-8", "replace")
        except Exception:
            return None

p = json.load(sys.stdin)
token = (p.get("token") or "").strip()
secret = p.get("secret") or ""
parts = token.split(".")
out = {"parts": len(parts)}
if len(parts) >= 2:
    out["header"] = decode_part(parts[0])
    out["payload"] = decode_part(parts[1])
    sig = parts[2] if len(parts) > 2 else ""
    out["signature_present"] = bool(sig)
    hdr = out.get("header") if isinstance(out.get("header"), dict) else {}
    alg = str(hdr.get("alg", ""))
    if secret:
        signing_input = (parts[0] + "." + parts[1]).encode()
        if alg.upper().startswith("HS"):
            digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(alg.upper())
            if digest:
                cand = b64u_enc(hmac.new(secret.encode(), signing_input, digest).digest())
                out["hmac_signature_valid"] = hmac.compare_digest(cand, sig)
                out["resigned_token"] = signing_input.decode() + "." + cand
        else:
            out["hmac_signature_valid"] = None
            out["note"] = "secret check only implemented for HS256/384/512"
    # alg none + tampered variants
    payload = out.get("payload")
    if isinstance(payload, dict):
        none_hdr = dict(hdr)
        none_hdr["alg"] = "none"
        none_tok = b64u_enc(json.dumps(none_hdr, separators=(",", ":")).encode()) + "." + parts[1] + "."
        out["alg_none_token"] = none_tok
        tampered = dict(payload)
        for k in ("admin", "is_admin", "role", "sub"):
            if k in tampered:
                if k == "role":
                    tampered[k] = "admin"
                elif k in ("admin", "is_admin"):
                    tampered[k] = True
                elif k == "sub":
                    tampered[k] = "admin"
        out["tampered_payload"] = tampered
out["token"] = token
print(json.dumps(out, indent=2, default=str))
