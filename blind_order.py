"""Blind order: make "the expectations were fixed before the run" a mechanical fact.

The kit shipped so far freezes expectations *after* the author's own run. That proves the files
were not edited post-publication; it cannot prove the author did not already know the answers.
The only way to move that line is to fix the order of operations and leave a record of it.

  python blind_order.py freeze --kit DIR     hash every kit file, write BLIND_FREEZE.json
  python blind_order.py run    --kit DIR -- <command...>
                                             refuse unless a freeze exists; record both clocks
  python blind_order.py check  --kit DIR     re-hash and report any file changed after the freeze

Refusals (exit 3, nothing written):
  freeze — a RUN_REPORT.json already exists in the kit (a freeze after a run is not a freeze),
           or a freeze already exists (re-freezing would launder the original),
           or the kit holds no expectations file to hash.
  run    — no BLIND_FREEZE.json, or a file has drifted since the freeze.

The record is only a claim about ordering: `frozen_at` and `started_at` both come from the same
machine clock, so it says "this clock said so", not "nobody cheated". Say it that way.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

FREEZE = "BLIND_FREEZE.json"
REPORT = "RUN_REPORT.json"
SKIP = {FREEZE, REPORT}
EXPECT_HINTS = ("EXPECTATIONS", "expectations", "expected", "MANIFEST")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def digest(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def walk(kit: pathlib.Path) -> dict[str, str]:
    out = {}
    for p in sorted(kit.rglob("*")):
        if p.is_file() and p.name not in SKIP and ".git" not in p.parts:
            out[str(p.relative_to(kit)).replace("\\", "/")] = digest(p)
    return out


def freeze(kit: pathlib.Path) -> int:
    if (kit / REPORT).exists():
        print(f"REFUSED: {REPORT} already exists — a freeze after a run is not a freeze", file=sys.stderr)
        return 3
    if (kit / FREEZE).exists():
        print(f"REFUSED: {FREEZE} already exists — re-freezing would launder the original", file=sys.stderr)
        return 3
    files = walk(kit)
    if not any(any(h in k for h in EXPECT_HINTS) for k in files):
        print("REFUSED: no expectations file in the kit to freeze", file=sys.stderr)
        return 3
    rec = {"frozen_at": now(), "kit": str(kit), "file_count": len(files), "files": files,
           "_honest_scope": ("frozen before any run in this kit; proves ordering of two readings on "
                             "one clock, not absence of prior knowledge")}
    (kit / FREEZE).write_text(json.dumps(rec, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"frozen {len(files)} files at {rec['frozen_at']}")
    return 0


def drift(kit: pathlib.Path) -> list[str]:
    rec = json.loads((kit / FREEZE).read_text(encoding="utf-8"))
    now_files = walk(kit)
    bad = []
    for k, v in rec["files"].items():
        if k not in now_files:
            bad.append(f"removed: {k}")
        elif now_files[k] != v:
            bad.append(f"changed: {k}")
    for k in now_files:
        if k not in rec["files"]:
            bad.append(f"added: {k}")
    return bad


def run(kit: pathlib.Path, cmd: list[str]) -> int:
    if not (kit / FREEZE).exists():
        print("REFUSED: no BLIND_FREEZE.json — freeze first, then run", file=sys.stderr)
        return 3
    bad = drift(kit)
    if bad:
        print("REFUSED: kit drifted since the freeze:\n  " + "\n  ".join(bad), file=sys.stderr)
        return 3
    frozen_at = json.loads((kit / FREEZE).read_text(encoding="utf-8"))["frozen_at"]
    started = now()
    proc = subprocess.run(cmd, cwd=str(kit))
    rep = {"frozen_at": frozen_at, "started_at": started,
           "ordering_ok": frozen_at < started, "exit": proc.returncode,
           "command": cmd, "finished_at": now(),
           "_honest_scope": "same machine clock; states the order the clock recorded, nothing more"}
    (kit / REPORT).write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"run exit {proc.returncode}; frozen_at {frozen_at} < started_at {started} "
          f"-> ordering_ok={rep['ordering_ok']}")
    return proc.returncode


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("freeze", "run", "check"))
    ap.add_argument("--kit", type=pathlib.Path, required=True)
    a, rest = ap.parse_known_args()
    kit = a.kit.resolve()
    if not kit.is_dir():
        print(f"REFUSED: {kit} is not a directory", file=sys.stderr)
        return 3

    if a.cmd == "freeze":
        return freeze(kit)
    if a.cmd == "check":
        if not (kit / FREEZE).exists():
            print("no freeze in this kit", file=sys.stderr)
            return 3
        bad = drift(kit)
        print("clean" if not bad else "drifted:\n  " + "\n  ".join(bad))
        return 0 if not bad else 3
    cmd = [c for c in rest if c != "--"]
    if not cmd:
        print("REFUSED: nothing to run", file=sys.stderr)
        return 3
    return run(kit, cmd)


if __name__ == "__main__":
    raise SystemExit(main())
