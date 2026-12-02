#!/usr/bin/env python3
"""Independent RFC 8785 canonicalizer answering the a2a JCS conformance contract.

Contract (from the corpus README / harness, reimplemented without importing it):
    <verifier> <target> <input.json>
  target is "rfc8785" or "card-signing-input".
  Answer on the last non-empty stdout line:
    exit 0 + {"canonical_utf8_hex": "<hex>"}   when bytes were produced
    exit 1                                     when the input has no canonical form

Nothing here imports the suite's reference module: number formatting, string
escaping, duplicate-member refusal, lone-surrogate refusal, UTF-16 code-unit
key ordering and the `signatures` exclusion are implemented locally.
"""
from __future__ import annotations

import json
import math
import sys
from decimal import Decimal

MAX_U64 = 1 << 64
CONTROL = {0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0C: "\\f", 0x0D: "\\r"}


class Refusal(ValueError):
    """The input has no RFC 8785 canonical form."""


def number(value: float) -> str:
    """ECMAScript Number::toString for a finite double (RFC 8785 3.2.2.3)."""
    if not math.isfinite(value):
        raise Refusal("NaN and Infinity have no JSON number form")
    if value == 0:
        return "0"
    if value < 0:
        return "-" + number(-value)
    sign, digits_tuple, exponent = Decimal(repr(value)).as_tuple()
    if not isinstance(exponent, int):
        raise Refusal("NaN and Infinity have no JSON number form")
    every = "".join(str(d) for d in digits_tuple)
    digits = every.rstrip("0")
    exponent += len(every) - len(digits)
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return f"{mantissa}e{'+' if e >= 0 else '-'}{abs(e)}"


def string(text: str) -> str:
    out = ['"']
    for ch in text:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise Refusal(f"lone surrogate U+{code:04X} is not a Unicode scalar value")
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code < 0x20:
            out.append(CONTROL.get(code, "\\u%04x" % code))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def value(v) -> str:
    if v is None:
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int):
        if abs(v) >= MAX_U64:
            raise Refusal("integer outside the IEEE 754 double range")
        try:
            return number(float(v))
        except OverflowError as exc:
            raise Refusal("integer outside the IEEE 754 double range") from exc
    if isinstance(v, float):
        return number(v)
    if isinstance(v, str):
        return string(v)
    if isinstance(v, list):
        return "[" + ",".join(value(i) for i in v) + "]"
    if isinstance(v, dict):
        keys = sorted(v, key=lambda k: k.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(string(k) + ":" + value(v[k]) for k in keys) + "}"
    raise Refusal(f"{type(v).__name__} is not a JSON value")


def _no_duplicates(pairs):
    out = {}
    for k, item in pairs:
        if k in out:
            raise Refusal(f"duplicate member {k!r} is not I-JSON")
        out[k] = item
    return out


def parse(text: str):
    return json.loads(text, object_pairs_hook=_no_duplicates)


def canonicalize(v) -> bytes:
    return value(v).encode("utf-8")


def signing_input(card) -> bytes:
    if isinstance(card, dict):
        card = {k: i for k, i in card.items() if k != "signatures"}
    return canonicalize(card)


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        return 1
    target, path = argv[1], argv[2]
    try:
        raw = open(path, "rb").read().decode("utf-8", "surrogatepass")
        parsed = parse(raw)
        if target == "rfc8785":
            out = canonicalize(parsed)
        elif target == "card-signing-input":
            out = signing_input(parsed)
        else:
            return 1
    except Exception:
        return 1
    print(json.dumps({"canonical_utf8_hex": out.hex()}, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
