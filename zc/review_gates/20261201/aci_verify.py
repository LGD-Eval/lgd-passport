#!/usr/bin/env python3
"""Conformance reader for ACI Draft Specification v0.9 (narko4u/aci-spec,
9fb47bbb), written from SPEC.md and the nineteen checks the corpus names.

One deployment per file: the manifests an organization publishes plus the
discovery files that point at them. Prints {verdict, codes}; the codes are the
checks that did not pass, each named after the normative sentence it reads.

Musts decide the verdict; three checks read SHOULDs, and a finding on those
alone is `indeterminate`, not a refusal.
"""
import json
import re
import sys
import datetime

MANIFEST_ROLES = {
    "identity.json": "identity",
    "capabilities.json": "capability",
    "knowledge.json": "knowledge",
    "trust.json": "trust",
    "agents.json": "agent",
}
LEVEL_NEEDS = {1: ["identity", "capability"],
               2: ["identity", "capability", "knowledge", "trust"],
               3: ["identity", "capability", "knowledge", "trust", "agent"]}

# Top-level members the specification defines, per manifest. Anything else has
# to start with x- (12.2) or it is EXT-001.
DEFINED = {
    "identity": {"manifest_version", "schema_version", "last_updated", "publisher",
                 "identifiers", "jurisdiction", "registration_number", "website",
                 "contact", "social", "brand", "description", "discovery",
                 "status", "superseded_by"},
    "capability": {"manifest_version", "schema_version", "last_updated", "publisher",
                   "industries", "pricing_model", "documentation", "products",
                   "services", "solutions", "discovery", "status", "superseded_by"},
    "knowledge": {"manifest_version", "schema_version", "last_updated", "publisher",
                  "domain", "domain_label", "concepts", "discovery",
                  "status", "superseded_by"},
    "trust": {"manifest_version", "schema_version", "last_updated", "publisher",
              "certifications", "patents", "compliance", "signatures", "history",
              "assertions", "discovery", "status", "superseded_by"},
    "agent": {"manifest_version", "schema_version", "last_updated", "publisher",
              "authentication", "discovery", "agents", "status", "superseded_by"},
    "discovery": {"aci_version", "last_updated", "manifests"},
}
# Members whose name a normative field already takes: an x- copy of one of these
# contradicts the field (12.2 rule 3), which is EXT-002.
NORMATIVE = {"publisher", "manifest_version", "last_updated", "identifiers",
             "agents", "concepts", "assertions", "products", "services"}

STATES = {"active", "deprecated", "superseded", "withdrawn"}
SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
FULL_TS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")


class Codes:
    def __init__(self):
        self.must = []
        self.warn = []

    def m(self, code):
        if code not in self.must:
            self.must.append(code)

    def w(self, code):
        if code not in self.warn:
            self.warn.append(code)


def load(case):
    raw, parsed = {}, {}
    for path, text in case["files"].items():
        raw[path] = text
        if path.endswith(".json") or path == ".well-known/aci":
            try:
                parsed[path] = json.loads(text)
            except Exception:
                parsed[path] = None
    return raw, parsed


def ts_state(value):
    """0 = full timestamp, 1 = ISO 8601 date without a time, 2 = not a timestamp."""
    if not isinstance(value, str):
        return 2
    if FULL_TS.match(value):
        try:
            datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
            return 0
        except ValueError:
            return 2
    if re.match(r"^\d{4}-\d{2}-\d{2}$", value):
        return 1
    return 2


def main(argv):
    case = json.load(open(argv[0]))
    level = int(argv[1]) if len(argv) > 1 else 3
    raw, parsed = load(case)
    c = Codes()
    needed = LEVEL_NEEDS[level]

    # ---- 13.1 (ACI-SER-001): JSON files parse. ---- 
    json_paths = [p for p, t in raw.items() if p.endswith(".json") or p == ".well-known/aci"]
    for p in json_paths:
        if parsed.get(p) is None:
            c.m("ACI-SER-001")
            raw[p] = None

    present = {role: (path in raw) for path, role in MANIFEST_ROLES.items()}
    published = {}
    for path, role in MANIFEST_ROLES.items():
        if present[role]:
            published[role] = parsed.get(path)

    # ---- 3.1-3.3 (ACI-LVL-001): the manifests a claimed level requires. ----
    for role in needed:
        if not present[role]:
            c.m("ACI-LVL-001")

    # ---- 5.2-9.2 (ACI-REQ-001): required members, plus identity identifiers. ----
    for role, body in published.items():
        if not isinstance(body, dict):
            continue
        for field in ("manifest_version", "last_updated", "publisher"):
            if not isinstance(body.get(field), str) or not body[field].strip():
                c.m("ACI-REQ-001")
        if role == "identity":
            ids = body.get("identifiers")
            if not isinstance(ids, list) or not ids:
                c.m("ACI-IDF-001")

    # ---- 10.1 (ACI-IDF-002, ACI-IDF-003): grammar and length. ----
    ident = published.get("identity")
    if isinstance(ident, dict) and isinstance(ident.get("identifiers"), list):
        for row in ident["identifiers"]:
            value = row.get("id") if isinstance(row, dict) else None
            if not isinstance(value, str):
                continue
            if len(value) > 128:
                c.m("ACI-IDF-003")
            segments = value.split(".")
            if len(segments) < 2 or not all(SEGMENT.match(s) for s in segments):
                c.m("ACI-IDF-002")

    # ---- 5.2 / 16 (ACI-TS-001): timestamps. A date without a time is a
    # SHOULD-level finding; text that is not a timestamp is not. ----
    for role, body in published.items():
        if isinstance(body, dict) and "last_updated" in body:
            state = ts_state(body["last_updated"])
            if state == 2:
                c.m("ACI-TS-001")
            elif state == 1:
                c.w("ACI-TS-001")
    disc = parsed.get(".well-known/aci")
    if isinstance(disc, dict) and "last_updated" in disc:
        state = ts_state(disc["last_updated"])
        if state == 2:
            c.m("ACI-TS-001")
        elif state == 1:
            c.w("ACI-TS-001")

    # ---- 17.2 (ACI-CON-001, ACI-CON-002): one version, one publisher. ----
    versions = {body["manifest_version"] for body in published.values()
                if isinstance(body, dict) and isinstance(body.get("manifest_version"), str)}
    if len(versions) > 1:
        c.m("ACI-CON-001")
    publishers = {body["publisher"] for body in published.values()
                  if isinstance(body, dict) and isinstance(body.get("publisher"), str)}
    if len(publishers) > 1:
        c.m("ACI-CON-002")

    # ---- 12.2 (ACI-EXT-001, ACI-EXT-002): unknown members need x-, and an x-
    # member may not restate a normative one. ----
    for role, body in published.items():
        if not isinstance(body, dict):
            continue
        defined = DEFINED[role]
        for key in body:
            if key.startswith("x-"):
                if key[2:] in NORMATIVE:
                    c.m("ACI-EXT-002")
                continue
            if key not in defined:
                c.m("ACI-EXT-001")

    # ---- 3.3 (ACI-LVL-002): a level-3 claim needs an operational endpoint. ----
    agents = published.get("agent")
    if isinstance(agents, dict) and isinstance(agents.get("agents"), list):
        usable = [a for a in agents["agents"] if isinstance(a, dict)
                  and isinstance(a.get("interface"), dict)
                  and a["interface"].get("type") and a["interface"].get("protocol")]
        if not usable:
            c.m("ACI-LVL-002")

    # ---- 9.4 (ACI-AGT-001): every agent declaration carries an id. ----
    if isinstance(agents, dict) and isinstance(agents.get("agents"), list):
        for a in agents["agents"]:
            if not isinstance(a, dict) or not isinstance(a.get("id"), str) or not a["id"].strip():
                c.m("ACI-AGT-001")

    # ---- 6.4/7.4/8.4/9.4 (ACI-BLK-001): the content blocks a level expects are
    # populated, not merely present. SHOULD-level. ----
    blocks = {"capability": ("products", "services", "solutions"),
              "knowledge": ("concepts",),
              "trust": ("assertions",),
              "agent": ("agents",)}
    for role in needed:
        body = published.get(role)
        if not isinstance(body, dict):
            continue
        if role in blocks:
            filled = any(isinstance(body.get(k), list) and body[k] for k in blocks[role])
            if not filled:
                c.w("ACI-BLK-001")

    # ---- 11.1 / 11.3 (ACI-LIF-001, ACI-LIF-002): states. SHOULD-level. ----
    def walk(node, entity=False):
        if isinstance(node, dict):
            named = entity or isinstance(node.get("id"), str)
            if named and isinstance(node.get("status"), str):
                if node["status"] not in STATES:
                    c.w("ACI-LIF-001")
                elif node["status"] == "superseded" and not node.get("superseded_by"):
                    c.w("ACI-LIF-002")
            for key, v in node.items():
                if key in ("products", "services", "solutions", "concepts",
                           "agents", "assertions") and isinstance(v, list):
                    walk(v, entity=True)
                elif key != "status":
                    walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v, entity)

    for body in published.values():
        walk(body)

    # ---- 4.1 (ACI-DIS-001): llms.txt links every manifest the level needs. ----
    llms = raw.get("llms.txt")
    if llms is None:
        c.m("ACI-DIS-001")
    else:
        targets = set(re.findall(r"\]\(([^)]+)\)", llms))
        basenames = {t.rstrip("/").split("/")[-1] for t in targets}
        for role in needed:
            path = next(p for p, r in MANIFEST_ROLES.items() if r == role)
            if path not in basenames:
                c.m("ACI-DIS-001")

    # ---- 4.2 (ACI-DIS-002 / ACI-DIS-003): the well-known file. Publishing it
    # is a SHOULD, its members are MUSTs, and its map must cover the level. ----
    if ".well-known/aci" not in raw:
        c.w("ACI-DIS-002")
    elif not isinstance(disc, dict):
        c.m("ACI-DIS-002")
    else:
        if not isinstance(disc.get("aci_version"), str) or not disc["aci_version"]:
            c.m("ACI-DIS-002")
        if not isinstance(disc.get("manifests"), dict):
            c.m("ACI-DIS-002")
        else:
            for role in needed:
                if role not in disc["manifests"]:
                    c.m("ACI-DIS-003")

    codes = c.must + c.warn
    verdict = "reject" if c.must else ("indeterminate" if c.warn else "accept")
    print(json.dumps({"verdict": verdict, "codes": codes}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
