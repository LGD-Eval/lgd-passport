# Changelog

## 1.2.2 — 2026-11-27

Now on PyPI (`pip install lgd-passport`). README install line corrected to the index name, with the release wheel kept as the no-index fallback. No verifier logic changed; the four readings below are the same run as 1.2.1.

- `selftest` 30/30, Node `negctl` 8/8, vector set 43/43 (error codes 21/21), parity 11/11 — all on the home machine, Python 3.13.18 / cryptography 50.0.2 / Node 22.23.2.

## 1.2.0 — 2026-11-27

First public release. Everything below was previously run only on the author's machine; the published numbers remain first-party dry runs.

- Python and Node implementations, no shared code, same semantics.
- `selftest` 30 checks; every negative must fail for the stated reason and carry a stable code.
- Vector set 43 checks: 8 JCS vectors, 1 golden bundle, 21 negatives, 6 identifier-resolution cases, 7 revocation cases, 4 status-list (TSL-shaped) cases.
- Cross-implementation parity 11 checks; error-code agreement 21 codes.
- Absorbed from published drafts: status-list/TSL interop (bit width 1/2/4/8, zlib, out-of-range rejection), identifier-equals-key-thumbprint binding (RFC 7638), passport TTL ceiling 86400 s, local ceiling on revocation-list staleness 3600 s.
- Not implemented, and stated as such: post-quantum candidate algorithms, selective disclosure (SD-JWT), a strong equality between identifier and responsible subject.

## Unreleased

- Nothing yet.


