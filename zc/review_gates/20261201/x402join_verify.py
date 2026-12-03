# -*- coding: utf-8 -*-
"""x402-evidence-join/v1 — the offer-to-settlement join, recomputed from the record."""
import json,sys,hashlib
def jcs(o): return json.dumps(o,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def sha(b): return hashlib.sha256(b).hexdigest()
def acc(r): return ("accepted","join_holds")
def rej(r): return ("rejected",r)
def ind(r): return ("indeterminate",r)

def run(d):
    o=d.get("offer") or {}; a=o.get("accepted") or {}
    pay=d.get("payment") or {}; au=pay.get("authorization") or {}
    rc=d.get("receipt") or {}; st=d.get("settlement") or {}
    fa=st.get("facilitator") or {}; lg=st.get("ledger") or {}
    dl=d.get("delivery") or {}; fl=d.get("fulfilment") or {}
    if rc.get("key_id") not in ((d.get("seller") or {}).get("key_ids") or []): return rej("seller_key_not_domain_bound")
    want=sha(jcs({"resource":o.get("resource"),"accepted":a}))
    if o.get("digest")!=want: return rej("offer_digest_mismatch")
    if pay.get("offer_digest")!=o.get("digest"): return rej("payment_not_for_offer")
    if (pay.get("signature") or {}).get("signer")!=au.get("from"): return rej("payer_not_authorization_signer")
    if au.get("to")!=a.get("payTo"): return rej("payee_not_offer_payee")
    if au.get("value")!=a.get("amount"): return rej("amount_not_offer_amount")
    if rc.get("offer_digest") is None: return ind("receipt_offer_unbound")
    if rc.get("offer_digest")!=o.get("digest"): return rej("receipt_names_other_offer")
    if not rc.get("transaction") and not lg.get("transaction"): return ind("settlement_reference_missing")
    if all(lg.get(k) is None for k in ("transaction","status","to","from","asset","value","network")):
        return ind("settlement_asserted_by_facilitator_only")
    if bool(fa.get("success"))!=(lg.get("status")=="success"): return rej("settlement_conflict")
    if (lg.get("to")!=a.get("payTo") or lg.get("value")!=a.get("amount")
        or lg.get("asset")!=a.get("asset") or lg.get("network")!=a.get("network")):
        return rej("ledger_transfer_not_offer_terms")
    if sha((dl.get("body") or "").encode())!=rc.get("delivery_digest"): return rej("delivery_digest_mismatch")
    if fl.get("evaluated") and fl.get("outcome")!="met": return rej("fulfilment_not_met")
    return acc(None)

def main():
    d=json.load(open(sys.argv[1],encoding="utf-8")); dec,why=run(d)
    print(json.dumps({"decision":dec,"reason":why},sort_keys=True))
    sys.exit({"accepted":0,"rejected":1,"indeterminate":2}[dec])
if __name__=="__main__": main()
