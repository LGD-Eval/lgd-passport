# A2A Agent Card canonicalization — second reader, same 110 answers

`vectors-a2a-jcs-v01` (a2aproject/a2a-tck @ `97b0072`, 57 vectors, two targets:
`rfc8785` 53 and `card-signing-input` 57) was already answered by `jcs_verify.py`.
This page records an independent second reader, `a2a_verify.py`, built from the
RFC 8785 text and a2a-spec §8.4.1 rules 2–3 alone, and the result of putting the
two side by side.

| reader | answers | disagreements with the corpus |
|---|---|---|
| `jcs_verify.py` | 110/110 | 0 |
| `a2a_verify.py` | 110/110 | 0 |
| naive (`json.dumps`) | 50/110 | — |

**The two readers agree on every one of the 110 answers**, byte for byte, including
the ten refusals and the two `signatures`-exclusion members where the answer is
"produce bytes, but not the input's bytes".

What the second reader had to get right, and what a naive one does not:

1. **Escaping is the mandatory set only** — quote, backslash, and control characters
   below U+0020, and there the short forms `\b \t \n \f \r` rather than `\u000a`.
   `json.dumps` writes `\u000a` and escapes every non-ASCII character, which diverges
   on the emoji, the combining sequence, the RTL text and the DEL-adjacent member.
2. **Numbers are binary64 rendered by ECMAScript `Number::toString`** — `0.000001`
   not `1e-06`, `1e+21` not `1000000000000000000000`, `-0` as `0`, `9007199254740993`
   as `9007199254740992`.
3. **Keys sort by UTF-16 code unit, not by code point and not by insertion order** —
   `b😀key` before `b＋key`, `x𐀀end` after `xend`.
4. **Text that has no canonical form is refused**: a lone surrogate in a key, in a
   value, or mid-string; `NaN`, `Infinity`, `-Infinity`; duplicate members.
5. **The signing target removes `signatures` unconditionally** — an empty array too.
   A reader that echoes the input back is scored as accepting a self-referential
   payload even when every byte of it is valid JSON.

A self-run is recorded as a self-run: both readers are ours, run on one machine.
