#!/usr/bin/env python3
"""Independent verifier for suite x402-payment-binding/v1.

Two verdicts per record: whether it identifies one EIP-3009 authorization, and
whether the chain read identifies the Transfer log that settled it. Own code; the
network table is the one x402 v1 publishes.
Contract: <verifier> <case>/case.json --json -> {"authorization":{...},"settlement":{...}}
exit 0 when both verified, 1 when either contradicted, 2 otherwise.
"""
import json, re, sys

V, C, I, N = "verified", "contradicted", "indeterminate", "not_evaluated"
CAIP2 = re.compile(r"^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$")
V1 = {
 "abstract":"eip155:2741","abstract-testnet":"eip155:11124","avalanche":"eip155:43114",
 "avalanche-fuji":"eip155:43113","base":"eip155:8453","base-sepolia":"eip155:84532",
 "celo":"eip155:42220","educhain":"eip155:41923","ethereum":"eip155:1","flare":"eip155:14",
 "hemi":"eip155:43111","hemi-testnet":"eip155:743111","iotex":"eip155:4689",
 "megaeth":"eip155:4326","monad":"eip155:143","monad-testnet":"eip155:10143",
 "peaq":"eip155:3338","polygon":"eip155:137","polygon-amoy":"eip155:80002",
 "sei":"eip155:1329","sei-testnet":"eip155:1328","skale-base-sepolia":"eip155:324705682",
 "stable":"eip155:988","stable-testnet":"eip155:2201","story":"eip155:1514",
}


def g(r, path):
    n = r
    for p in path.split("."):
        if not isinstance(n, dict) or p not in n:
            return None
        n = n[p]
    return n


def nid(value):
    if not isinstance(value, str):
        return None
    return value if CAIP2.fullmatch(value) else V1.get(value)


def same(a, b):
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b


def kind(r):
    return g(r, "binding.kind")


def bound_network(r):
    return g(r, "offer.accepted.network") if kind(r) == "accepted_option" else g(r, "binding.authorization.network")


def logs(r):
    ls = g(r, "chain_read.logs")
    return [x for x in ls if isinstance(x, dict)] if isinstance(ls, list) else []


def asset_logs(r, event):
    asset = g(r, "binding.authorization.asset") or g(r, "offer.accepted.asset")
    return [x for x in logs(r) if x.get("event") == event and same(x.get("address"), asset)]


def read_bound(r):
    b = nid(bound_network(r))
    return b is not None and b == nid(g(r, "chain_read.network"))


def read_ok(r):
    return g(r, "chain_read.status") == "ok" and read_bound(r)


def scope_incomplete(r):
    if kind(r) == "accepted_option":
        return False
    sc = g(r, "binding.authorization")
    return kind(r) != "authorization" or not all(g(sc, f) for f in ("network", "asset", "payer", "nonce"))


def network_unknown(r):
    named = [bound_network(r)]
    if g(r, "binding.settlement") is not None:
        named.append(g(r, "binding.settlement.network"))
    return any(nid(x) is None for x in named)


def binding_wrong(r):
    if kind(r) != "authorization":
        return False
    b = nid(g(r, "binding.authorization.network"))
    pairs = [(b, nid(g(r, "offer.accepted.network"))),
             (g(r, "binding.authorization.asset"), g(r, "offer.accepted.asset"))]
    if g(r, "payment.authorization") is not None:
        pairs += [(g(r, "binding.authorization.payer"), g(r, "payment.authorization.from")),
                  (g(r, "binding.authorization.nonce"), g(r, "payment.authorization.nonce"))]
    if g(r, "binding.settlement") is not None:
        pairs.append((b, nid(g(r, "binding.settlement.network"))))
    return not all(same(a, c) for a, c in pairs)


def option_multi(r):
    if kind(r) != "accepted_option" or not read_ok(r):
        return False
    fits = [x for x in asset_logs(r, "Transfer")
            if same(x.get("to"), g(r, "offer.accepted.payTo")) and same(x.get("value"), g(r, "offer.accepted.amount"))]
    return len(fits) > 1


AUTH = (
 ("authorization_scope_incomplete", I, scope_incomplete),
 ("binding_network_unknown", I, network_unknown),
 ("binding_not_record_authorization", C, binding_wrong),
 ("option_fits_more_than_one_payment", I, option_multi),
 ("bound_by_accepted_option_only", I, lambda r: kind(r) == "accepted_option"),
)


def event_for(r, ev):
    payer, nonce = g(r, "binding.authorization.payer"), g(r, "binding.authorization.nonce")
    for x in asset_logs(r, ev):
        if same(x.get("authorizer"), payer) and same(x.get("nonce"), nonce):
            return x
    return None


def state_used(r):
    st = g(r, "chain_read.authorization_state")
    if not isinstance(st, dict):
        return None
    if not (same(st.get("authorizer"), g(r, "binding.authorization.payer"))
            and same(st.get("nonce"), g(r, "binding.authorization.nonce"))):
        return None
    used = st.get("used")
    return used if isinstance(used, bool) else None


def past_before(r):
    before, head = g(r, "payment.authorization.validBefore"), g(r, "chain_read.head.timestamp")
    if not (isinstance(before, str) and before.isdigit()) or type(head) is not int:
        return False
    return g(r, "chain_read.head.finalized") is True and head >= int(before)


def identified(r):
    used = event_for(r, "AuthorizationUsed") or {}
    tx, idx = used.get("transaction"), g(r, "binding.settlement.log_index")
    if idx is not None:
        for x in logs(r):
            if same(x.get("transaction"), tx) and x.get("log_index") == idx:
                return x
        return None
    tr = [x for x in asset_logs(r, "Transfer") if same(x.get("transaction"), tx)]
    return tr[0] if len(tr) == 1 else None


def transfer_count(r):
    tx = (event_for(r, "AuthorizationUsed") or {}).get("transaction")
    return sum(same(x.get("transaction"), tx) for x in asset_logs(r, "Transfer"))


def terms_wrong(r):
    x = identified(r)
    if x is None:
        return True
    return not (x.get("event") == "Transfer" and same(x.get("address"), g(r, "binding.authorization.asset"))
                and same(x.get("from"), g(r, "binding.authorization.payer"))
                and same(x.get("to"), g(r, "offer.accepted.payTo"))
                and same(x.get("value"), g(r, "offer.accepted.amount")))


def other_tx(r):
    named, used = g(r, "binding.settlement.transaction"), event_for(r, "AuthorizationUsed")
    return used is not None and named is not None and not same(named, used.get("transaction"))


def settle_checks(rec, a):
    return (
     ("authorization_not_identified", I, a["state"] != V),
     ("no_chain_read", N, g(rec, "chain_read") is None),
     ("chain_read_failed", I, g(rec, "chain_read.status") != "ok"),
     ("chain_read_not_bound_network", I, not read_bound(rec)),
     ("authorization_canceled", C, event_for(rec, "AuthorizationCanceled") is not None),
     ("authorization_expired_unused", C, event_for(rec, "AuthorizationUsed") is None and state_used(rec) is False and past_before(rec)),
     ("authorization_not_yet_used", I, event_for(rec, "AuthorizationUsed") is None and state_used(rec) is False),
     ("authorization_use_not_read", I, event_for(rec, "AuthorizationUsed") is None),
     ("transaction_did_not_use_authorization", C, other_tx(rec)),
     ("transaction_carries_more_than_one_transfer", I, g(rec, "binding.settlement.log_index") is None and transfer_count(rec) > 1),
     ("transfer_not_authorization_terms", C, terms_wrong(rec)),
    )


def decide(rec):
    a = {"state": V, "reason": "authorization_identified"}
    for code, st, fires in AUTH:
        if fires(rec):
            a = {"state": st, "reason": code}
            break
    s = {"state": V, "reason": "transfer_identified"}
    for code, st, fires in settle_checks(rec, a):
        if fires:
            s = {"state": st, "reason": code}
            break
    return {"authorization": a, "settlement": s}


def main():
    args = [x for x in sys.argv[1:] if x != "--json"]
    rec = json.load(open(args[0])) if args else {}
    ans = decide(rec)
    print(json.dumps(ans, separators=(",", ":")))
    states = [ans["authorization"]["state"], ans["settlement"]["state"]]
    return 0 if all(x == V for x in states) else (1 if C in states else 2)


if __name__ == "__main__":
    sys.exit(main())
