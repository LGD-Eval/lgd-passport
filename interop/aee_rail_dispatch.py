"""One rail, two declared profiles, and a refusal for everything else.

This is the shape the upstream #817 ask describes from the other side: instead
of one verifier being handed every corpus and inventing words for profiles it
does not implement, a rail declares what it implements, routes on that, and
declines the rest with exit 2 (the contract's "did not judge" code).

Declared:
  https://in-toto.io/attestation/adversarial-execution-evidence/v0.7  (JSON statement)
  aee-scitt-cose/v0.1                                                (COSE_Sign1 carriage)

Input is a file. Dispatch:
  - JSON with "transparentStatement"            -> COSE carriage reader
  - JSON shaped as an in-toto statement         -> uibc_core.aee
    (including a foreign predicateType: that profile's own rule is to refuse
     it with `predicate-type-unsupported`, so this is judged, not declined)
  - anything else                               -> exit 2, no verdict line
"""
import json
import sys

from uibc_core import aee

import scitt_cose_reader as cose


def main(argv=None) -> int:
    args = [a for a in (sys.argv[1:] if argv is None else argv) if not a.startswith("-")]
    if len(args) != 1:
        return aee.main(args or ["--help"])
    path = args[0]
    try:
        with open(path, "rb") as f:
            obj = json.loads(f.read().decode("utf-8"))
    except Exception:
        return aee.main([path])
    if isinstance(obj, dict) and "transparentStatement" in obj:
        rep = cose.verify(path)
    elif isinstance(obj, dict) and ("predicateType" in obj or obj.get("_type")):
        rep = aee.verify_file(path)
    else:
        sys.stderr.write("declined: not a declared profile\n")
        return 2
    print(json.dumps(rep))
    return 0 if rep.get("verdict") == "valid" else 1


if __name__ == "__main__":
    sys.exit(main())
