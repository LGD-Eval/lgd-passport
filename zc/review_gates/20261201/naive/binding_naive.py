#!/usr/bin/env python3
"""Baseline reader: a valid Ed25519 signature over the manifest is treated as
the whole question. It never asks whether the signed manifest is canonical,
whether a required role was covered, whether the covered bytes are the bytes on
disk, whether the ATIF pointer resolves, or whether dependencies were covered."""
import argparse, json, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

p = argparse.ArgumentParser(); p.add_argument("case"); p.add_argument("--json", action="store_true")
a = p.parse_args()
corpus = os.path.dirname(os.path.dirname(os.path.abspath(a.case)))
man = json.load(open(os.path.join(corpus, "MANIFEST.json")))
try:
    raw = open(os.path.join(a.case, "trial", "binding", "manifest.json"), "rb").read()
    sig = bytes.fromhex(open(os.path.join(a.case, "trial", "binding", "manifest.sig")).read().strip())
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["publicKey"])).verify(sig, raw)
    out = {"verdict": "verified", "codes": []}
except Exception:
    out = {"verdict": "failed", "codes": ["signer-key-mismatch"]}
print(json.dumps(out))
