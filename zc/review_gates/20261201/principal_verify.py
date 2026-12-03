#!/usr/bin/env python3
"""Independent verifier for suite principal-action/v1.

Is an action bound to the principals an identity provider authenticated? Own code:
a local RFC 8785 canonicaliser, DSSE PAE, strict JSON, Ed25519 through aigen_verify.
Contract: <verifier> <case>/case.json --json -> {"decision","reason"[,"delegation"]};
exit 0 verified, 1 rejected.
"""
import base64, binascii, decimal, hashlib, json, re, sys
from datetime import datetime
from urllib.parse import urlsplit

from aigen_verify import ed25519_verify

PT = "https://w3id.org/agent-evidence/predicate/v1/principal-action"
ST = "https://in-toto.io/Statement/v1"
PAY = "application/vnd.in-toto+json"
ROLES = ("user", "agent", "sponsor", "approver")
MEMBERS = ("issuer", "subject", "clientId", "audience", "authMethod", "source", "tokenDigest",
           "issuedAt", "expiresAt", "kid", "key", "keyThumbprint", "jwksDigest")
OPT = ("tenant", "identityProvider", "pinnedThumbprint", "act", "idJag")
SOURCES = frozenset({"jwt-access-token", "id-token", "jwt-assertion", "id-jag"})
AUTHM = frozenset({"none", "client_secret_post", "client_secret_basic", "client_secret_jwt",
                   "private_key_jwt", "tls_client_auth", "self_signed_tls_client_auth"})
IDPS = frozenset({"okta", "entra", "auth0", "keycloak", "self_issued", "other"})
TPM = {"RSA": ("e", "kty", "n"), "EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}
PRIV = frozenset({"d", "p", "q", "dp", "dq", "qi", "oth", "k"})
HEX64 = re.compile(r"[0-9a-f]{64}")
TPSH = re.compile(r"[A-Za-z0-9_-]{43}")
UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z")
OKTA = (".okta.com", ".oktapreview.com", ".okta-emea.com", ".okta-gov.com")
ENTRA = frozenset({"login.microsoftonline.com", "login.microsoftonline.us",
                   "login.chinacloudapi.cn", "sts.windows.net"})
SELF = frozenset({"https://self-issued.me", "https://self-issued.me/v2"})


# --- RFC 8785 ---
def _jstr(x):
    out = ['"']
    for ch in x:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _jnum(x):
    if isinstance(x, int):
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ValueError("nonfinite")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    t = decimal.Decimal(repr(abs(x))).as_tuple()
    s = "".join(str(d) for d in t.digits)
    n = len(s) + t.exponent
    s = s.rstrip("0")
    k = len(s)
    if k <= n <= 21:
        out = s + "0" * (n - k)
    elif 0 < n <= 21:
        out = s[:n] + "." + s[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + s
    else:
        e = n - 1
        out = (s if k == 1 else s[0] + "." + s[1:]) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


def _jdump(v):
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (int, float)):
        return _jnum(v)
    if isinstance(v, str):
        return _jstr(v)
    if isinstance(v, list):
        return "[" + ",".join(_jdump(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(_jstr(k) + ":" + _jdump(v[k])
                              for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    raise ValueError("type")


def canon(v):
    return _jdump(v).encode("utf-8")


def pae(ptype, payload):
    return b"DSSEv1 %d %s %d %s" % (len(ptype.encode()), ptype.encode(),
                                   len(payload), payload)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def thumbprint(k):
    return b64url(hashlib.sha256(canon({m: k[m] for m in TPM[k["kty"]]})).digest())


def provider(iss):
    parts = urlsplit(iss)
    host = (parts.hostname or "").lower()
    if iss.rstrip("/") in SELF:
        return "self_issued"
    if host.endswith(OKTA):
        return "okta"
    if host in ENTRA or host.endswith(".ciamlogin.com"):
        return "entra"
    if host.endswith(".auth0.com"):
        return "auth0"
    segs = [s for s in parts.path.split("/") if s]
    if segs[:1] == ["auth"]:
        segs = segs[1:]
    if len(segs) == 2 and segs[0] == "realms":
        return "keycloak"
    return "other"


def text(v):
    return isinstance(v, str) and v != ""


def instant(v):
    if not isinstance(v, str) or not UTC.fullmatch(v):
        raise ValueError("time")
    return datetime.fromisoformat(v.replace("Z", "+00:00"))


def act_subjects(act):
    out = []
    while act is not None:
        if not isinstance(act, dict) or not text(act.get("sub")) or set(act) - {"sub", "act"}:
            return None
        out.append(act["sub"])
        act = act.get("act")
    return out


def approval_ok(a):
    return (isinstance(a, dict) and set(a) == {"subject", "approvalDigest"}
            and text(a["subject"]) and isinstance(a["approvalDigest"], str)
            and bool(HEX64.fullmatch(a["approvalDigest"])))


def members_ok(p):
    if not all(text(p[m]) for m in ("subject", "clientId", "kid", "keyThumbprint")):
        return False
    aud = p["audience"]
    if not (isinstance(aud, list) and aud and all(text(a) for a in aud) and len(set(aud)) == len(aud)):
        return False
    if p["source"] not in SOURCES or p["authMethod"] not in AUTHM:
        return False
    if not all(isinstance(p[m], str) and HEX64.fullmatch(p[m]) for m in ("tokenDigest", "jwksDigest")):
        return False
    if "tenant" in p and not text(p["tenant"]):
        return False
    if "identityProvider" in p and p["identityProvider"] not in IDPS:
        return False
    if "pinnedThumbprint" in p and not (isinstance(p["pinnedThumbprint"], str)
                                        and TPSH.fullmatch(p["pinnedThumbprint"])):
        return False
    return isinstance(p["issuer"], str)


def key_ok(k):
    if not isinstance(k, dict) or k.get("kty") not in TPM:
        return False
    if set(k) & PRIV:
        return False
    return all(text(k.get(m)) for m in TPM[k["kty"]])


def check_principal(p, at, pins):
    if not isinstance(p, dict):
        return "principal_malformed"
    if any(m not in p for m in MEMBERS):
        return "principal_member_missing"
    if set(p) - set(MEMBERS) - set(OPT):
        return "principal_member_unknown"
    iss = p["issuer"]
    if not (isinstance(iss, str) and iss.startswith("https://") and len(iss) > 8):
        return "principal_issuer_invalid"
    if not members_ok(p):
        return "principal_malformed"
    if not key_ok(p["key"]):
        return "principal_key_invalid"
    tp = thumbprint(p["key"])
    if tp != p["keyThumbprint"]:
        return "principal_thumbprint_mismatch"
    if p["key"].get("kid") != p["kid"]:
        return "principal_kid_mismatch"
    declared = p.get("identityProvider")
    if declared is not None and isinstance(iss, str):
        d = provider(iss)
        if d != "other" and declared != d:
            return "principal_provider_mismatch"
    if "pinnedThumbprint" in p and p["pinnedThumbprint"] != p["keyThumbprint"]:
        return "principal_pin_mismatch"
    try:
        issued, expires = instant(p["issuedAt"]), instant(p["expiresAt"])
    except ValueError:
        return "principal_malformed"
    if expires <= issued:
        return "principal_malformed"
    if at < issued:
        return "principal_not_yet_valid"
    if at >= expires:
        return "principal_expired"
    if iss not in pins:
        return "principal_issuer_untrusted"
    if tp not in pins.get(iss, []):
        return "principal_key_not_pinned"
    if "act" in p and act_subjects(p["act"]) is None:
        return "principal_act_malformed"
    if "idJag" in p:
        return "principal_idjag_undefined"
    return None


class Rec:
    def __init__(self, env):
        self.env = env
        self.payload = b""
        self.st = None
        try:
            self.payload = base64.b64decode(str(env["payload"]), validate=True)
            self.st = json.loads(self.payload)
        except (KeyError, TypeError, ValueError, binascii.Error):
            self.st = None

    def well_formed(self):
        s = self.st
        if not isinstance(s, dict) or s.get("_type") != ST or s.get("predicateType") != PT:
            return False
        sub = s.get("subject")
        if not (isinstance(sub, list) and len(sub) == 1 and isinstance(sub[0], dict)
                and sub[0].get("name") == "action" and isinstance(sub[0].get("digest"), dict)
                and list(sub[0]["digest"]) == ["sha256"]
                and isinstance(sub[0]["digest"]["sha256"], str)):
            return False
        pred = s.get("predicate")
        if not isinstance(pred, dict) or set(pred) - {"action", "principals", "approvals"}:
            return False
        if not isinstance(pred.get("action"), dict) or not isinstance(pred.get("principals"), dict):
            return False
        ap = pred.get("approvals", [])
        return isinstance(ap, list) and all(approval_ok(a) for a in ap)

    def signed(self, producer):
        try:
            sigs = self.env["signatures"]
            sig = base64.b64decode(str(sigs[0]["sig"]), validate=True)
        except (KeyError, IndexError, TypeError, ValueError, binascii.Error):
            return False
        if len(sigs) != 1 or self.env.get("payloadType") != PAY:
            return False
        return bool(ed25519_verify(producer, pae(PAY, self.payload), sig))

    def action_ok(self):
        a = self.st["predicate"]["action"]
        if set(a) != {"tool", "argumentsDigest", "at"} or not text(a["tool"]):
            return False
        if not (isinstance(a["argumentsDigest"], str) and HEX64.fullmatch(a["argumentsDigest"])):
            return False
        try:
            instant(a["at"])
        except ValueError:
            return False
        return True


def decide(producer, rec, pins):
    def rej(reason):
        return {"decision": "rejected", "reason": reason}

    if not rec.well_formed():
        return rej("statement_malformed")
    if not rec.signed(producer):
        return rej("recorder_signature_invalid")
    if rec.payload != canon(rec.st):
        return rej("statement_not_canonical")
    if not rec.action_ok():
        return rej("action_malformed")
    pred = rec.st["predicate"]
    action = pred["action"]
    if rec.st["subject"][0]["digest"]["sha256"] != sha(canon(action)):
        return rej("action_digest_mismatch")
    block = pred["principals"]
    if not block or set(block) - set(ROLES):
        return rej("principals_malformed")
    at = instant(action["at"])
    for role in ROLES:
        if role in block:
            problem = check_principal(block[role], at, pins)
            if problem:
                return rej(f"principal_{role}:{problem}")
    if "user" not in block or "agent" not in block:
        return rej("principals_need_user_and_agent")
    user, agent = block["user"], block["agent"]
    chain = act_subjects(user["act"]) if "act" in user else []
    if chain and chain[0] not in (agent["subject"], agent["clientId"]):
        return rej("principal_act_names_another_agent")
    signers = {a["subject"] for a in pred.get("approvals", [])}
    if "approver" in block and block["approver"]["subject"] not in signers:
        return rej("principal_approver_not_an_approval_signer")
    delegation = "act-chain" if "act" in user else "act-absent"
    strict = bool(chain) and all(r in block for r in ROLES)
    return {"decision": "verified", "reason": "strict" if strict else "basic",
            "delegation": delegation}


def main():
    args = [a for a in sys.argv[1:] if a != "--json"]
    if not args:
        print(json.dumps({"decision": "rejected", "reason": "statement_malformed"}))
        return 1
    import os
    p = args[0]
    d = p if os.path.isdir(p) else os.path.dirname(os.path.abspath(p))
    try:
        case = json.load(open(p if p.endswith(".json") else os.path.join(d, "case.json")))
        producer = base64.b64decode(str(case["producerKey"]), validate=True)
        env = json.load(open(os.path.join(d, case["envelope"])))
        pins = {str(k): [str(t) for t in v] for k, v in dict(case.get("pins", {})).items()}
    except (OSError, KeyError, TypeError, ValueError, binascii.Error):
        print(json.dumps({"decision": "rejected", "reason": "statement_malformed"}))
        return 1
    try:
        ans = decide(producer, Rec(env), pins)
    except (KeyError, TypeError, AttributeError, IndexError, ValueError):
        ans = {"decision": "rejected", "reason": "statement_malformed"}
    print(json.dumps(ans, separators=(",", ":")))
    return 0 if ans["decision"] == "verified" else 1


if __name__ == "__main__":
    sys.exit(main())
