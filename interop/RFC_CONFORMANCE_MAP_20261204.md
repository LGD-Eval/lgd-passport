# RFC 9942 / RFC 9943 conformance map — relying-party side

**Scope.** This maps one artefact, `scitt_cose_reader.py`, against the two documents that
`vectors-scitt-cose/MANIFEST.json` declares it carries: RFC 9943 (architecture) and RFC 9942
(receipts), plus RFC 9052 §4.4 and RFC 9162 §2.1.3.2 through them. Both were fetched from
rfc-editor.org on 2026-12-04 and read as text; every quotation below is from those copies.

**What this is not.** It is not a conformance certificate and nobody has certified it. It is a
statement of which requirements the reader decides, which it declines, and which belong to
another party entirely — written so a reviewer can disagree with a specific row instead of with
the whole claim.

---

## 1. One finding worth the reader's time: §6.3 is a TS-side rule, and reading it as an RP rule breaks everything

RFC 9943 §6.3 reads:

> However, the unprotected header of a Signed Statement MUST be set to an empty map before the
> Signed Statement can be included in a Statement Sequence.

and two paragraphs later:

> The multiple Receipts MAY be attached to the unprotected header of the Signed Statement
> creating a Transparent Statement.

RFC 9942 §4.3 registers the `receipts` header parameter (394) "to enable Receipts to be conveyed
in the protected **and unprotected** headers".

So the empty-map rule is a condition on what a TS puts into its log, not a ground on which a
relying party may reject. An RP that enforced it would reject **every legitimate Transparent
Statement** — receipts are precisely what makes the unprotected header non-empty.

I know this because I wrote it the wrong way first. My structural probe rejected all 27 statements
in the suite on `unprotected-not-empty`, then reported a suite that fails 27/27. The corpus was
right; the rule was mine. That is the same failure mode as the two earlier rollbacks in this work
(the `agent-audit-record` "vocabulary mismatch" and the `exit 2` decline patch): a requirement read
one clause too strictly, then defended as a defect in someone else's artefact.

The probe now records the fact and does not judge on it. The trap is documented here because it is
cheap to fall into and expensive to notice.

---

## 2. Requirements the reader decides (RP side)

Checked two ways: by the reader (which returns per-vector codes) and by a structural probe that
never reads the reader's code (`rfc_conformance_probe.py`). Where they disagree, the row says so.

| id | requirement | source | reader | probe |
| --- | --- | --- | --- | --- |
| R1 | Signed Statement is COSE_Sign1, tag 18 | RFC 9052 §2, RFC 9942 §4.3 | yes | 27/27 tag 18 |
| R2 | Receipts carried in `receipts` (394) | RFC 9942 §4.3 | yes | 27/27 carry receipts |
| R3 | Receipt is itself COSE_Sign1 | RFC 9942 §4.3 | yes | 29/29 receipts tagged |
| R4 | Receipt protected header carries `alg` (1) and `vds` (395) | RFC 9942 §5.2.1 | yes | 28/29 present; the 29th is the declared `receipt-vds-absent` vector |
| R5 | Receipt carries `vdp` (396) → `inclusion-proof` (-1) | RFC 9942 §5.2.1 | yes | 27/29; the two absences are the declared `inclusion-proof-absent` and the indeterminate family of §3.1 |
| R6 | `leaf-index < tree-size`, else fail | RFC 9942 §5.2 (quoting RFC 9162 §2.1.3.2) | yes | matches `inclusion-proof-unapplicable` vector |
| R7 | Detached profile payload ⇒ root recomputed from proof | RFC 9942 §4.4 | yes — arithmetic written in this repo, not imported from the generator | n/a |
| R8 | Issuer signature over `Sig_structure` per RFC 9052 §4.4 | RFC 9943 §6.3 step 2 | yes | blind (semantic) |
| R9 | CWT `iss` (15) present, 1 ≤ len ≤ 8192 | RFC 9943 §6 | yes | 26/27; absence = declared `cwt-claims-absent` vector |
| R10 | `kid` (4) required when neither `x5t` (34) nor `x5chain` (33) | RFC 9943 §6 | yes | 27/27 satisfied |
| R11 | Claims appear exactly once; `sub` recomputed from payload | RFC 9943 §6, RFC 9597 | yes | blind (semantic) |
| R12 | `exp` / `nbf` evaluated against `verificationTime`, not wall clock | RFC 9943 §7 | yes | blind by construction |

The probe is blind on 13 of 27 vectors. Those are the ones whose defect is semantic — signature,
digest, issuer identity, time, `crit` handling. A structural probe cannot see them and I am not
going to count its silence as agreement. They are decided by the reader, and the reader's codes
match the manifest on all of them except the one corpus defect in §4.

---

## 3. Four families where the RFCs do not decide

The suite marks four vectors `kind: "indeterminate"`, each listing several admissible readings.
This is the most useful part of the corpus and the part most likely to be argued about, so our
choice is stated rather than left implicit.

| vector | what is undecided | corpus readings | our choice | why |
| --- | --- | --- | --- | --- |
| `v3283077e` | A receipt is signed and valid but carries no inclusion-proof type | `inclusion-required` / `any-registered-proof` / `unsupported-proof-type` | `receipt-proof-type-unsupported` — refuse | RFC 9943 §7 says a receipt "contains inclusion proofs". A receipt that proves only "a TS signed this" answers a different question than "is this in the log". Admitting it would let a caller believe inclusion was checked when it was not. Refusal is recoverable; a false admission is not. |
| `v71d601cc` | Payload content type carried only in `typ`, not `content-type` | `typ-sufficient` / `content-type-required` / `sniff-payload` | valid | RFC 9052 §3.1 makes `content-type` a SHOULD. Requiring it would refuse artefacts the registry says are conformant. |
| `v7ee278` | Two receipts, same signer, same tree size, different roots | `verify-any-one` / `verify-all` / `equivocation-detected` | valid, but **both roots returned** | We admit on the any-one reading, and we do not claim equivocation detection. What we do instead is surface `roots: [...]` in the verdict, so a caller who takes the strict reading can see the divergence without changing our code. Weakest of the four choices and labelled as such. |
| `va145ee9` | No registration-time claim in the receipt | `time-not-required` / `freshness-required` / `iat-required-by-policy` | valid | RFC 9943 §7 says registration time "is recorded" by the TS; nothing in RFC 9942 requires carrying it. Freshness is a policy matter, and a policy that wants it can demand it. |

A reader that silently picked one reading for each and reported "27/27" would be hiding four
decisions. Ours are above; each is one line of code to change if a reviewer prefers another.

---

## 4. The one corpus defect

`vc1d2e16ca13eaeb3` expects `statement-expired`. The statement's `exp` (claim 4) is 1789038000 and
`verificationTime` is 1788955200 — the expiry is **82,800 s after** the verification instant, so by
the manifest's own stated rule the statement is not expired. The sibling vector
`vc8520277aa73cf0a` has `nbf` a year in the future, direction correct, so this is one sign error in
generation, not a convention. Reproduced independently in `check_exp_direction.py` and reported as
issue `#821`. Our reader returns `valid` here and is therefore the 1 failure of 27.

I am not adjusting the reader to match a vector whose arithmetic contradicts its own expectation.
If the maintainers rule the other way — say, that `exp` in this profile is relative rather than
absolute — that is a one-line change and I will make it.

---

## 5. Requirements that belong to the TS, and are not implemented

Stated plainly because a conformance map that omits them reads as a claim to have them.

| requirement | source | status |
| --- | --- | --- |
| TS produces COSE receipts | RFC 9943 §5.1 | not implemented — we are an RP, not a TS |
| Registration policy syntactically checks the issuer; trust-anchor list maintained | RFC 9943 §5.1.1.1 | not implemented |
| Registration policies and trust anchors are made transparent | RFC 9943 §5.1.1.1 | not implemented |
| TS applies the most recently registered policy | RFC 9943 §5.1.1.1 | not implemented |
| Bootstrapping: at least one of the three methods | RFC 9943 §5.1.2 | not implemented |
| Statement registered before its receipt is released | RFC 9943 §6.3 step 5 | not implemented |
| Append-only log maintained; auditors can check it | RFC 9943 §3, §9.1 | not implemented |
| Multi-TS consistency, equivocation response | RFC 9943 §9.1 | not implemented |

This is the honest shape of the artefact: one side of one protocol. The corpus lets an RP be
checked because receipts are given to it; nothing here demonstrates a transparency service.

---

## 6. Reproduce

```
python3 rfc_conformance_probe.py <corpus>/vectors-scitt-cose        # structural, independent
python3 scitt_cose_reader.py <corpus>/statements/<id>.json          # the artefact under test
python3 check_exp_direction.py <corpus>                             # the §4 defect
```

Probe output on 2026-12-04: `agrees 4, clean 6, probe-blind 13, indeterminate 4, unexplained 0`.

All runs are mine. No external party has verified this map; the offer in `REPLAY_INVITATION.md`
and issue `#4` stands, and this document is one more thing they can check rather than take on
trust.

---

# 中文摘要

**范围**：把 `scitt_cose_reader.py` 对照 RFC 9942 / RFC 9943（2026-12-04 从 rfc-editor.org 取原文）逐条映射。这不是符合性证书，没有第三方认证。

**一条值得一读的发现**：RFC 9943 §6.3「未被保护头必须为空」是**透明服务侧**在入日志之前的条件；同一节两段之后明说多张收据「可以附加到未被保护头，形成透明语句」，RFC 9942 §4.3 也明写收据可置于受保护**和未被保护**头。把这条当读器拒判依据，会把**每一条合法透明语句**都拒掉。我第一版探针就是这么错的：27 条全判 `unprotected-not-empty`，报「27/27 全挂」——错在规则，不在语料。这与此前两次撤回（词表不一致、exit 2 拒判）是同一类错：把条款读严一格，再当成别人的缺陷。

**RP 侧判定项**：12 条，逐条给依据与实证；结构探针在 27 条里 13 条「看不见」——那些是签名/摘要/身份/时间/crit 的语义缺陷，探针读不出，也不把沉默算作一致。

**四族未决**：语料自己标了 `indeterminate`。我们逐条写明选哪个读法及理由；其中「同一树大小两套根」我们按任一成立即准入，但把两套根都返回，**不声称能检测等价分叉**（equivocation）——四条里最弱的一条，已标注。

**一条语料缺陷**：`vc1d2e16ca13eaeb3` 的 exp 比验证时间晚 82,800 秒，按语料自己的规则不该判「已过期」。不迁就读器，已在 `#821` 提。

**TS 侧八项**：未实现，如实列出——我们只是协议的一侧，没有任何一处证明我们实现了透明服务。
