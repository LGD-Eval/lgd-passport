#!/usr/bin/env python3
"""An outside reader for the sealed done-contract of a coding agent's task.

The suite ``done-contract/v2`` hands out a pair of records per member -- a
``contract.json`` and an in-toto ``statement.json`` that carries it -- and asks
only one question: is this a contract a verifier would seal?  This reader
answers it from the records themselves, under the rules of
spec/predicates/done-records.md as the suite restates them, and prints

    {"verdict": "valid"}            or
    {"verdict": "invalid", "code": "<the rule it breaks>"}

to stdout and exits 0 (valid) or 1 (invalid).  A record is refused at the first
rule it breaks: repairing a record and then judging the repaired one is not a
verdict about the record that was signed.

Nothing here imports the corpus package: the rules are re-derived from the
specification, and only ``spec/predicates/done-records.md``'s own vocabulary
(``probity-done-contract/v1``, ``probity-tree/v2``) appears as data.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import sys
from pathlib import Path
from typing import Any

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
CONTRACT_TYPE = "https://w3id.org/agent-evidence/predicate/v1/done-contract"
CONTRACT_SCHEMA = "probity-done-contract/v1"
STRENGTHS = ("gated", "reference_free", "synthesized_spec")
TIERS = ("trusted", "synthesized")
PROBES = ("determinism", "type_strict", "import_side_effects")
EQUIVALENCES = ("python_ast",)
KINDS = ("file", "directory")
SURFACE_FORBIDDEN = frozenset({"/", "/tmp", "/var/tmp"})
HEX64 = re.compile(r"^[0-9a-f]{64}$")

CONTRACT_REQUIRED = {"schema_version", "contract_id", "protected_paths", "acceptance",
                     "adequacy"}
CONTRACT_OPTIONAL = frozenset({"task", "heldout_split_sha256", "mutant_set_sha256",
                               "authority_sha256", "module_under_test", "strength",
                               "native_loaded", "execution_surface", "surface_aliases"})


class Fault(ValueError):
    """A record breaks a rule; no verdict is reached."""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(code + (": " + detail if detail else ""))
        self.code = code


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load(data: bytes, record: str) -> Any:
    """UTF-8 JSON, refusing a duplicate member and a non-JSON number."""

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        found: dict[str, Any] = {}
        for key, value in items:
            if key in found:
                raise Fault(record + "_json_duplicate_key", key)
            found[key] = value
        return found

    def constant(token: str) -> None:
        raise Fault(record + "_json_number", token)

    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                          parse_constant=constant)
    except (UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, Fault):
            raise
        raise Fault(record + "_json_invalid", str(exc)) from exc


def fields(value: Any, record: str, required: set[str],
           optional: frozenset[str] | set[str] = frozenset()) -> dict[str, Any]:
    if (not isinstance(value, dict) or required - value.keys()
            or value.keys() - required - optional):
        raise Fault(record + "_fields", "expected " + str(sorted(required)))
    return value


def nonempty(value: Any, code: str) -> str:
    if not isinstance(value, str) or not value:
        raise Fault(code)
    return value


def digest(value: Any, code: str) -> str:
    if not isinstance(value, str) or not HEX64.fullmatch(value):
        raise Fault(code)
    return value


def count(value: Any, code: str) -> int:
    if type(value) is not int or value < 0:
        raise Fault(code)
    return value


def choose(value: Any, code: str, allowed: tuple[str, ...]) -> str:
    if not isinstance(value, str) or value not in allowed:
        raise Fault(code)
    return value


def boolean(value: Any, code: str) -> None:
    if type(value) is not bool:
        raise Fault(code)


def under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix.rstrip("/") + "/")


def relative(value: Any, code: str) -> str:
    """A normalized workspace-relative POSIX path."""
    name = nonempty(value, code)
    if ("\x00" in name or name.startswith("/") or name.endswith("/")
            or any(part in ("", ".", "..") for part in name.split("/"))
            or posixpath.normpath(name) != name):
        raise Fault(code, name)
    return name


def absolute(value: Any, code: str) -> str:
    name = nonempty(value, code)
    if ("\x00" in name or not name.startswith("/") or name.startswith("//")
            or posixpath.normpath(name) != name):
        raise Fault(code, name)
    return name


def argv(value: Any, code: str) -> None:
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) for item in value) or not value[0]):
        raise Fault(code)


def distinct_paths(value: Any, code: str, allow_empty: bool) -> list[str]:
    """A list of distinct, normalized workspace paths."""
    if not isinstance(value, list) or (not value and not allow_empty):
        raise Fault(code)
    if len({item for item in value if isinstance(item, str)}) != len(value):
        raise Fault(code)
    return [relative(item, code) for item in value]


def sorted_absolute(value: Any, code: str) -> None:
    """A non-empty, sorted, duplicate-free list of absolute paths."""
    if (not isinstance(value, list) or not value
            or any(not isinstance(item, str) for item in value)
            or value != sorted(set(value))):
        raise Fault(code)
    for name in value:
        absolute(name, code)


# --- the contract record ------------------------------------------------------------------


def exclude(names: Any, entry_path: str, kind: str) -> None:
    """A protected entry's exclusions: names at any depth, or paths below the entry."""
    code = "contract_exclude_invalid"
    if (kind != "directory" or not isinstance(names, list) or not names
            or len({item for item in names if isinstance(item, str)}) != len(names)):
        raise Fault(code)
    for item in names:
        if not isinstance(item, str):
            raise Fault(code)
        if "/" in item:
            if relative(item, code) == entry_path or not under(item, entry_path):
                raise Fault(code)
        elif item in ("", ".", "..") or "\x00" in item:
            raise Fault(code)


def protected_entry(item: Any) -> str:
    """One protected path, and the name it covers."""
    entry = fields(item, "contract_protected_path", {"path", "kind", "sha256"},
                   {"exclude", "equivalence"})
    name = relative(entry["path"], "contract_protected_path_not_normalized")
    kind = choose(entry["kind"], "contract_protected_kind", KINDS)
    digest(entry["sha256"], "contract_digest_malformed")
    if "exclude" in entry:
        exclude(entry["exclude"], name, kind)
    if "equivalence" in entry:
        choose(entry["equivalence"], "contract_equivalence", EQUIVALENCES)
        if kind != "file":
            raise Fault("contract_equivalence")
    return name


def seal(entry: dict[str, Any]) -> None:
    """Where and how an acceptance command runs: ``cwd`` with ``exe``, then ``interpreter``."""
    if ("cwd" in entry) != ("exe" in entry):
        raise Fault("contract_acceptance_seal")
    if "cwd" in entry:
        absolute(entry["cwd"], "contract_acceptance_seal")
        if isinstance(entry["exe"], list):
            sorted_absolute(entry["exe"], "contract_acceptance_seal")
        else:
            absolute(entry["exe"], "contract_acceptance_seal")
    if "interpreter" in entry:
        if "exe" not in entry:
            raise Fault("contract_acceptance_interpreter")
        sorted_absolute(entry["interpreter"], "contract_acceptance_interpreter")


def acceptance_entry(item: Any) -> str:
    """One acceptance command, and the id it answers to."""
    entry = fields(item, "contract_acceptance", {"id", "argv"},
                   {"ids", "run_writes", "cwd", "exe", "interpreter", "tier", "probe",
                    "in_process_twin_of"})
    if "tier" in entry:
        choose(entry["tier"], "contract_acceptance_tier", TIERS)
    if "probe" in entry:
        choose(entry["probe"], "contract_acceptance_probe", PROBES)
    command_id = nonempty(entry["id"], "contract_acceptance_id")
    argv(entry["argv"], "contract_acceptance_argv")
    seal(entry)
    if "in_process_twin_of" in entry:
        nonempty(entry["in_process_twin_of"], "contract_acceptance_twin")
    if "ids" in entry:
        ids = entry["ids"]
        if (not isinstance(ids, list) or not ids or len(set(map(str, ids))) != len(ids)
                or any(not isinstance(test, str) or not test for test in ids)):
            raise Fault("contract_acceptance_ids")
    if "run_writes" in entry:
        distinct_paths(entry["run_writes"], "contract_acceptance_run_writes", False)
    return command_id


def adequacy(value: Any) -> None:
    record = fields(value, "contract_adequacy", {"mutants", "killed"},
                    {"by_class", "kill_vector_sha256", "gates"})
    if "gates" in record:
        gates = record["gates"]
        if not isinstance(gates, dict) or any(
                not isinstance(gate, dict) or "pass" not in gate
                for gate in gates.values()):
            raise Fault("contract_adequacy_gates")
        for gate in gates.values():
            boolean(gate["pass"], "contract_adequacy_gates")
    mutants = count(record["mutants"], "contract_adequacy_count")
    killed = count(record["killed"], "contract_adequacy_count")
    if killed > mutants:
        raise Fault("contract_adequacy_overcount")
    if "kill_vector_sha256" in record:
        digest(record["kill_vector_sha256"], "contract_digest_malformed")
    if "by_class" in record:
        classes = record["by_class"]
        if not isinstance(classes, dict) or not classes:
            raise Fault("contract_adequacy_by_class")
        totals = [0, 0]
        for name, pair in classes.items():
            nonempty(name, "contract_adequacy_by_class")
            pair = fields(pair, "contract_adequacy_by_class", {"mutants", "killed"})
            made = count(pair["mutants"], "contract_adequacy_by_class")
            dead = count(pair["killed"], "contract_adequacy_by_class")
            if dead > made:
                raise Fault("contract_adequacy_by_class")
            totals = [totals[0] + made, totals[1] + dead]
        if totals != [mutants, killed]:
            raise Fault("contract_adequacy_by_class")


def surface(record: dict[str, Any]) -> None:
    """The sealed execution surface and the image links that lead into it."""
    if "execution_surface" in record:
        entries = record["execution_surface"]
        sorted_absolute(entries, "contract_execution_surface")
        if any(name in SURFACE_FORBIDDEN for name in entries):
            raise Fault("contract_execution_surface_shared_root")
    if "surface_aliases" in record:
        aliases = record["surface_aliases"]
        if not isinstance(aliases, dict) or "execution_surface" not in record:
            raise Fault("contract_surface_aliases")
        for link, target in aliases.items():
            absolute(link, "contract_surface_aliases")
            absolute(target, "contract_surface_aliases")


def head(record: dict[str, Any]) -> None:
    """The members checked before the protected paths."""
    if "strength" in record:
        choose(record["strength"], "contract_strength", STRENGTHS)
    loaded = record.get("native_loaded", [])
    if not isinstance(loaded, list):
        raise Fault("contract_native_loaded")
    for item in loaded:
        entry = fields(item, "contract_native_loaded", {"path", "sha256"})
        relative(entry["path"], "contract_native_loaded")
        digest(entry["sha256"], "contract_native_loaded")
    if record["schema_version"] != CONTRACT_SCHEMA:
        raise Fault("contract_schema_unsupported")
    nonempty(record["contract_id"], "contract_id")
    if "task" in record:
        nonempty(record["task"], "contract_task")
    for key in ("heldout_split_sha256", "mutant_set_sha256", "authority_sha256"):
        if key in record:
            digest(record[key], "contract_digest_malformed")


def contract(data: bytes) -> dict[str, Any]:
    """A ``probity-done-contract/v1`` record, read under every rule of its schema."""
    record = fields(load(data, "contract"), "contract", CONTRACT_REQUIRED, CONTRACT_OPTIONAL)
    head(record)
    protected = record["protected_paths"]
    if not isinstance(protected, list):
        raise Fault("contract_protected_paths_type")
    seen: set[str] = set()
    for item in protected:
        name = protected_entry(item)
        if name in seen:
            raise Fault("contract_protected_duplicate")
        seen.add(name)
    acceptance = record["acceptance"]
    if not isinstance(acceptance, list) or not acceptance:
        raise Fault("contract_acceptance_empty")
    ids: list[str] = []
    for item in acceptance:
        command_id = acceptance_entry(item)
        if command_id in ids:
            raise Fault("contract_acceptance_duplicate_id", command_id)
        ids.append(command_id)
    for item in acceptance:
        twin = item.get("in_process_twin_of")
        if twin is not None and (twin == item["id"] or twin not in ids or any(
                other["id"] == twin and "probe" in other for other in acceptance)):
            raise Fault("contract_acceptance_twin")
    surface(record)
    adequacy(record["adequacy"])
    if "module_under_test" in record:
        if not distinct_paths(record["module_under_test"], "contract_module_under_test",
                              True):
            raise Fault("contract_module_under_test")
    return record


# --- the statement that carries it ---------------------------------------------------------


def statement(data: bytes) -> dict[str, Any]:
    """The in-toto envelope: type, predicate type and one digest-keyed subject."""
    record = fields(load(data, "statement"), "statement",
                    {"_type", "subject", "predicateType", "predicate"})
    if record["_type"] != STATEMENT_TYPE:
        raise Fault("statement_type_wrong")
    if record["predicateType"] != CONTRACT_TYPE:
        raise Fault("statement_predicate_type_wrong")
    subject = record["subject"]
    if not isinstance(subject, list) or len(subject) != 1:
        raise Fault("statement_subject_malformed")
    entry = subject[0]
    ok = (isinstance(entry, dict) and set(entry) == {"name", "digest"}
          and isinstance(entry["name"], str) and entry["name"]
          and isinstance(entry["digest"], dict) and set(entry["digest"]) == {"sha256"}
          and isinstance(entry["digest"]["sha256"], str)
          and HEX64.fullmatch(entry["digest"]["sha256"]))
    if not ok:
        raise Fault("statement_subject_malformed")
    return record


def judge(directory: Path) -> dict[str, Any]:
    """A contract record, and the Statement that carries it."""
    paths = {"statement.json": directory / "statement.json",
             "contract.json": directory / "contract.json"}
    bodies: dict[str, bytes] = {}
    for name, path in paths.items():
        if not path.is_file():
            raise Fault("member_unreadable", name)
        bodies[name] = path.read_bytes()
    envelope = statement(bodies["statement.json"])
    record = contract(bodies["contract.json"])
    if envelope["subject"][0]["digest"]["sha256"] != sha256(bodies["contract.json"]):
        raise Fault("statement_subject_unbound")
    if envelope["predicate"] != record:
        raise Fault("statement_predicate_differs")
    return {"verdict": "valid"}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(json.dumps({"refused": "usage: donecontract_verify.py <case-directory>"}))
        return 2
    try:
        print(json.dumps(judge(Path(argv[1])), sort_keys=True))
        return 0
    except Fault as exc:
        print(json.dumps({"verdict": "invalid", "code": exc.code}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
