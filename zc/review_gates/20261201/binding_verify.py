#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""artifact-binding/v1 — read a signed binding record over a trial directory.

Contract: `binding_verify.py <case-dir> --json`

Three verdicts, not two, and the third is why this reader exists:

  verified         the covered bytes are the bytes on disk, the signer is the pinned key,
                   the record is canonical, its dependencies are covered
  failed           the record shows a tampered, mis-signed or non-canonical claim
  not-established  a required artifact or dependency was never covered — the record is
                   incomplete rather than wrong, and calling that a failure accuses a
                   producer over a file nobody ever wrote

Read from the fixtures and the corpus MANIFEST; the wheel does not ship the
contract text, so the reader states what it needed rather than implying a spec
it did not have.
"""
import argparse
import hashlib
import json
import os
import posixpath
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROFILE_ROLES = {
    "harbor/single-step/v1": [
        "atif_trajectory", "collected_artifact", "collection_manifest",
        "grading_stderr", "grading_stdout", "reward", "trial_lock", "trial_result",
    ],
    "dependency-selection/v1": [
        "lockfile_before", "lockfile_after", "skill_instructions",
        "provenance_check_output", "vulnerability_scan_output", "approval",
    ],
}
HASHED_KEYS = ("sha256", "sha1", "sha512")


class Answer(Exception):
    def __init__(self, verdict, codes):
        super().__init__(codes)
        self.verdict, self.codes = verdict, codes


def canonical(node):
    if node is None:
        return "null"
    if node is True:
        return "true"
    if node is False:
        return "false"
    if isinstance(node, str):
        return json.dumps(node, ensure_ascii=False, separators=(",", ":"))
    if isinstance(node, int):
        return str(node)
    if isinstance(node, float):
        body = repr(node)
        if body.endswith(".0"):
            body = body[:-2]
        return body
    if isinstance(node, list):
        return "[" + ",".join(canonical(i) for i in node) + "]"
    if isinstance(node, dict):
        keys = sorted(node, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(canonical(k) + ":" + canonical(node[k]) for k in keys) + "}"
    raise Answer("failed", ["manifest-encoding-not-canonical"])


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def trial_path(trial, rel):
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel:
        raise Answer("not-established", ["artifact-absent"])
    norm = posixpath.normpath(rel)
    if norm.startswith(".."):
        raise Answer("not-established", ["artifact-absent"])
    return os.path.join(trial, norm)


def by_role(manifest, role):
    for entry in manifest.get("artifacts") or []:
        if isinstance(entry, dict) and entry.get("role") == role:
            return entry
    return None


def read_manifest(trial):
    path = os.path.join(trial, "binding", "manifest.json")
    if not os.path.isfile(path):
        raise Answer("not-established", ["artifact-absent"])
    with open(path, "rb") as handle:
        raw = handle.read()
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise Answer("failed", ["manifest-encoding-not-canonical"]) from exc
    if not isinstance(manifest, dict):
        raise Answer("failed", ["manifest-encoding-not-canonical"])
    # the signed bytes must be the canonical bytes: whitespace or key order that
    # a re-serialiser would change means two readers can sign different things
    if raw != canonical(manifest).encode("utf-8"):
        raise Answer("failed", ["manifest-encoding-not-canonical"])
    return manifest, raw


def check_signature(trial, manifest, raw, pinned_hex):
    sig_path = os.path.join(trial, "binding", "manifest.sig")
    if not os.path.isfile(sig_path):
        raise Answer("failed", ["signer-key-mismatch"])
    with open(sig_path, "r", encoding="utf-8") as handle:
        sig_hex = handle.read().strip()
    key_id = sha256(bytes.fromhex(pinned_hex))
    if manifest.get("signer_key_id") != key_id:
        raise Answer("failed", ["signer-key-mismatch"])
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_hex)).verify(
            bytes.fromhex(sig_hex), raw)
    except Exception as exc:
        raise Answer("failed", ["signer-key-mismatch"]) from exc


def check_roles(manifest, profile):
    required = PROFILE_ROLES.get(profile)
    if required is None:
        raise Answer("not-established", ["artifact-absent"])
    held = {entry.get("role") for entry in manifest.get("artifacts") or [] if isinstance(entry, dict)}
    if not set(required).issubset(held):
        # the two profiles name this differently: the consumer-held profile says
        # which role it needed, the trial profile says an artifact is absent
        code = "required-role-absent" if profile == "dependency-selection/v1" else "artifact-absent"
        raise Answer("not-established", [code])


def check_artifacts(trial, manifest):
    problems = []
    for entry in manifest.get("artifacts") or []:
        if not isinstance(entry, dict):
            raise Answer("not-established", ["artifact-absent"])
    for entry in manifest.get("artifacts") or []:
        path = trial_path(trial, entry.get("path"))
        if not os.path.isfile(path):
            raise Answer("not-established", ["artifact-absent"])
        with open(path, "rb") as handle:
            data = handle.read()
        digests = {key: entry[key] for key in HASHED_KEYS if isinstance(entry.get(key), str)}
        if not digests:
            raise Answer("not-established", ["artifact-absent"])
        for key, value in digests.items():
            if hashlib.new(key, data).hexdigest() != value:
                problems.append("artifact-digest-mismatch")
        length = entry.get("length")
        if isinstance(length, bool) or not isinstance(length, int) or length != len(data):
            problems.append("artifact-length-mismatch")
    if problems:
        raise Answer("failed", problems)


def check_atif(trial, manifest):
    atif = manifest.get("atif")
    if not isinstance(atif, dict):
        raise Answer("failed", ["atif-document-digest-mismatch"])
    if atif.get("present") is not True:
        return
    document = atif.get("document_sha256")
    pointer = atif.get("pointer") or {}
    if not isinstance(document, str) or not document:
        raise Answer("failed", ["atif-document-digest-mismatch"])
    entry = by_role(manifest, "atif_trajectory")
    if entry is None:
        raise Answer("not-established", ["artifact-absent"])
    if entry.get("sha256") != document:
        raise Answer("failed", ["atif-document-digest-mismatch"])
    pointer_path = pointer.get("manifest_path")
    if isinstance(pointer_path, str) and pointer_path:
        # the pointer has to resolve to a manifest whose own record names this document
        resolved = os.path.normpath(os.path.join(trial, pointer_path))
        if os.path.isfile(resolved):
            with open(resolved, "rb") as handle:
                pointed = json.loads(handle.read().decode("utf-8", "replace"))
            if isinstance(pointed, dict) and pointed.get("atif", {}).get("document_sha256") != document:
                raise Answer("failed", ["atif-document-digest-mismatch"])


def check_dependencies(manifest):
    deps = manifest.get("dependencies")
    if not isinstance(deps, dict) or deps.get("status") != "covered" or deps.get("uncovered"):
        raise Answer("not-established", ["dependencies-incomplete"])


def check_profile(manifest, profile, in_force):
    if profile != "dependency-selection/v1":
        return
    if not isinstance(in_force, dict):
        raise Answer("failed", ["role-not-in-force"])
    entry = by_role(manifest, "skill_instructions")
    if entry is None:
        raise Answer("not-established", ["artifact-absent"])
    pinned = in_force.get("skill_instructions")
    if not isinstance(pinned, str) or entry.get("sha256") != pinned:
        raise Answer("failed", ["role-not-in-force"])


def assess(case_dir):
    corpus = os.path.dirname(os.path.dirname(os.path.abspath(case_dir)))
    manifest_path = os.path.join(corpus, "MANIFEST.json")
    with open(manifest_path, "rb") as handle:
        suite_manifest = json.loads(handle.read().decode("utf-8"))
    pinned = suite_manifest.get("publicKey")
    profile = suite_manifest.get("profile")
    in_force = suite_manifest.get("inForce")
    trial = os.path.join(case_dir, "trial")
    if not os.path.isdir(trial):
        raise Answer("not-established", ["artifact-absent"])
    manifest, raw = read_manifest(trial)
    check_signature(trial, manifest, raw, pinned)
    check_roles(manifest, profile)
    check_artifacts(trial, manifest)
    check_atif(trial, manifest)
    check_dependencies(manifest)
    check_profile(manifest, profile, in_force)
    return "verified", []


def main(argv=None):
    parser = argparse.ArgumentParser(prog="binding_verify")
    parser.add_argument("case")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        verdict, codes = assess(args.case)
    except Answer as exc:
        verdict, codes = exc.verdict, exc.codes
    except (OSError, ValueError):
        verdict, codes = "not-established", ["artifact-absent"]
    sys.stdout.write(json.dumps({"verdict": verdict, "codes": codes}) + "\n")
    return 0 if verdict == "verified" else 1


if __name__ == "__main__":
    raise SystemExit(main())
