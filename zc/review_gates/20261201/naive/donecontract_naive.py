#!/usr/bin/env python3
"""A naive reader for done-contract, written to be caught rather than to be right.

It does what a reader does who trusts the claim instead of the record: parse the
statement, parse the contract, check that the subject digest names the contract
bytes, and call it valid.  It never looks at the contract's own rules -- which
path is protected, whether a command is sealed, whether the adequacy counts add
up.  Every invalid member that breaks a mere member rule therefore gets sealed
anyway, and the suite says so.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path


def main(argv: list[str]) -> int:
    directory = Path(argv[1])
    try:
        contract_bytes = (directory / "contract.json").read_bytes()
        envelope = json.loads((directory / "statement.json").read_bytes().decode("utf-8"))
        json.loads(contract_bytes.decode("utf-8"))
        bound = envelope["subject"][0]["digest"]["sha256"]
    except Exception:
        print(json.dumps({"verdict": "invalid"}))
        return 1
    if bound != hashlib.sha256(contract_bytes).hexdigest():
        print(json.dumps({"verdict": "invalid"}))
        return 1
    print(json.dumps({"verdict": "valid"}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
