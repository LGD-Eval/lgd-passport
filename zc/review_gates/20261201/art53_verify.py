#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""open-weight-art53/v1 — read a release record against AI Act Article 53(2).

Contract: `art53_verify.py case.json --json`

The exemption lifts Article 53(1)(a) and (b) from providers who release under a
free and open-source licence permitting access, use, modification and distribution,
with parameters, architecture information and usage information made public — and
it does not apply to models with systemic risk. What this reader does is check
**what the record carries**, never what a licence means in court:

  exempt          every condition evidenced
  not-exempt      the record shows a condition failing
  not-established the record is silent where it had to speak

Silence never passes. Two traps kept apart on purpose: an exempt release may still
lack the copyright policy and the training-content summary (the exemption names
only (a) and (b)), and "public weights" is a claim that needs a digest and a
location, not just the word.
"""
import argparse
import json
import os
import posixpath
import re
import sys

CASE_SCHEMA = "open-weight-case/v1"
RELEASE_SCHEMA = "open-weight-release/v1"
HEX64 = re.compile(r"[0-9a-f]{64}")
COMPUTE_PRESUMPTION = 1e25  # Article 51(2): 10^25 FLOPs
# licences that permit access, use, modification and distribution
OPEN = frozenset({
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0",
    "CC0-1.0", "CC-BY-4.0", "CC-BY-3.0", "Unlicense", "0BSD", "Zlib",
})
# licences that name the freedoms and then narrow one of them
RESTRICTIVE = re.compile(r"(-NC|-ND\b|NC-|ND-\b|NonCommercial|NoDerivatives)", re.I)

EXEMPT = "exempt"
NOT_EXEMPT = "not-exempt"
UNESTABLISHED = "not-established"


class Answer(Exception):
    def __init__(self, decision, reason):
        super().__init__(reason)
        self.decision, self.reason = decision, reason


def resolve(root, rel):
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        raise Answer(UNESTABLISHED, "release_record_unavailable")
    norm = posixpath.normpath(rel)
    if norm.startswith(".."):
        raise Answer(UNESTABLISHED, "release_record_unavailable")
    return os.path.join(root, norm)


def load(path):
    with open(path, "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


def url_of(value):
    return isinstance(value, dict) and isinstance(value.get("url"), str) and value["url"].strip()


def judge(release):
    if not isinstance(release, dict) or release.get("schema_version") != RELEASE_SCHEMA:
        raise Answer(UNESTABLISHED, "release_record_schema")

    licence = release.get("licence")
    spdx = licence.get("spdx") if isinstance(licence, dict) else None
    if not isinstance(spdx, str) or not spdx.strip():
        raise Answer(UNESTABLISHED, "licence_not_recognised")
    if spdx.startswith("LicenseRef-") or spdx not in OPEN:
        if RESTRICTIVE.search(spdx):
            raise Answer(NOT_EXEMPT, "licence_restricts_use")
        if spdx.startswith("LicenseRef-"):
            raise Answer(UNESTABLISHED, "licence_not_recognised")
        # a licence this reader does not hold a reading of: silence, not a guess
        raise Answer(UNESTABLISHED, "licence_not_recognised")

    weights = release.get("weights")
    if not isinstance(weights, dict):
        raise Answer(UNESTABLISHED, "weights_not_public")
    access = weights.get("access")
    if access == "private":
        raise Answer(NOT_EXEMPT, "weights_not_public")
    if access != "public":
        # gated, sign-in, "on request": whether that is publicly available is a
        # question for the authority, so the reader says what it cannot establish
        raise Answer(UNESTABLISHED, "weights_access_gated")
    digest = weights.get("sha256")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest) or not url_of({"url": weights.get("url")}):
        raise Answer(UNESTABLISHED, "weights_not_digest_bound")

    if not url_of(release.get("architecture")):
        raise Answer(UNESTABLISHED, "architecture_not_evidenced")
    if not url_of(release.get("usage")):
        raise Answer(UNESTABLISHED, "usage_information_not_evidenced")

    if "monetisation" not in release:
        raise Answer(UNESTABLISHED, "monetisation_not_stated")
    monetisation = release["monetisation"]
    if not isinstance(monetisation, list):
        raise Answer(UNESTABLISHED, "monetisation_not_stated")
    if monetisation:
        raise Answer(NOT_EXEMPT, "monetised_release")

    risk = release.get("systemic_risk")
    if not isinstance(risk, dict):
        raise Answer(UNESTABLISHED, "systemic_risk_not_stated")
    if url_of({"url": risk.get("commission_designation")}):
        raise Answer(NOT_EXEMPT, "systemic_risk_designated")
    training = release.get("training")
    compute = training.get("compute_flop") if isinstance(training, dict) else None
    if isinstance(compute, bool) or not isinstance(compute, (int, float)):
        raise Answer(UNESTABLISHED, "training_compute_not_stated")
    if compute >= COMPUTE_PRESUMPTION:
        if url_of({"url": risk.get("commission_decision_not_systemic")}):
            return EXEMPT, "all_conditions_evidenced"
        raise Answer(NOT_EXEMPT, "systemic_risk_presumed")
    return EXEMPT, "all_conditions_evidenced"


def assess(case_path):
    case = load(case_path)
    if not isinstance(case, dict) or case.get("schema_version") != CASE_SCHEMA:
        raise Answer(UNESTABLISHED, "release_record_schema")
    root = os.path.dirname(os.path.abspath(case_path))
    path = resolve(root, case.get("release"))
    if not os.path.isfile(path):
        raise Answer(UNESTABLISHED, "release_record_unavailable")
    return judge(load(path))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="art53_verify")
    parser.add_argument("case")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        decision, reason = assess(args.case)
    except Answer as exc:
        decision, reason = exc.decision, exc.reason
    except (OSError, ValueError):
        decision, reason = UNESTABLISHED, "release_record_unavailable"
    sys.stdout.write(json.dumps({"decision": decision, "reason": reason}) + "\n")
    return 0 if decision == EXEMPT else 1


if __name__ == "__main__":
    raise SystemExit(main())
