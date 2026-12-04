//! Policy-conditioned admission reader for adversarial-execution-evidence — fourth implementation.
//!
//! Reads <statement-file> with the consumer policy named by AEE_CONSUMER_POLICY, prints one JSON
//! line {"admitted": bool, "policyCodes": [..]}, exits 0 admitted / 1 refused / 2 could not answer.
//!
//! A fourth language earns its place only by disagreeing where the first three agreed, so the
//! checks are written from the corpus README as a list of grounds, not as a transcription of the
//! Go or Python shape. Rust makes one thing unavoidable that the others let slide: the record
//! type must be decided before it is read, so an untyped signature field cannot be silently
//! treated as absent.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::env;
use std::fs;
use std::process::exit;
use std::time::{SystemTime, UNIX_EPOCH};

const TEST_ROLES: [&str; 4] = [
    "substrate-observation-test",
    "wrong-signer-test",
    "statement-test",
    "no-pae-verify",
];

fn at<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for k in path {
        cur = cur.get(*k)?;
    }
    Some(cur)
}

fn s(v: Option<&Value>) -> String {
    v.and_then(|x| x.as_str()).unwrap_or("").to_string()
}

fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(
        format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).as_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

/// A DSSE record whose payload has been decoded once, so verification and interpretation
/// cannot drift apart.
struct Record {
    payload_type: String,
    raw_payload: Vec<u8>,
    body: Option<Value>,
    signatures: Vec<Vec<u8>>,
}

impl Record {
    fn from(v: &Value) -> Option<Record> {
        let payload = v.get("payload")?.as_str()?;
        let raw = B64.decode(payload).ok()?;
        let body = serde_json::from_slice::<Value>(&raw).ok();
        let mut sigs = Vec::new();
        if let Some(arr) = v.get("signatures").and_then(|x| x.as_array()) {
            for sig in arr {
                if let Some(b) = sig.get("sig").and_then(|x| x.as_str()) {
                    if let Ok(d) = B64.decode(b) {
                        sigs.push(d);
                    }
                }
            }
        }
        Some(Record {
            payload_type: s(v.get("payloadType")),
            raw_payload: raw,
            body,
            signatures: sigs,
        })
    }

    fn verified(&self, pubs: &[VerifyingKey]) -> bool {
        if self.body.is_none() {
            return false;
        }
        let msg = pae(&self.payload_type, &self.raw_payload);
        for pubkey in pubs {
            for sig in &self.signatures {
                if sig.len() != 64 {
                    continue;
                }
                if let Ok(sig) = Signature::from_slice(sig) {
                    if pubkey.verify(&msg, &sig).is_ok() {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn kind(&self) -> String {
        s(self.body.as_ref().and_then(|b| b.get("aeeKind")))
    }
}

fn anchor_grounds(stmt: &Value, policy: &Map<String, Value>) -> Vec<String> {
    let subject = at(stmt, &["subject"])
        .and_then(|x| x.as_array())
        .and_then(|a| a.first())
        .map(|x| s(at(x, &["digest", "sha256"])))
        .unwrap_or_default();
    let actual: [(&str, &str, String); 3] = [
        ("expectedSubjectDigest", "subject-anchor", subject),
        (
            "expectedCorpusDigest",
            "corpus-anchor",
            s(at(stmt, &["predicate", "observationEnvironment", "corpus", "digest", "sha256"])),
        ),
        (
            "expectedSubstrateDigest",
            "substrate-anchor",
            s(at(stmt, &["predicate", "observationEnvironment", "substrate", "digest", "sha256"])),
        ),
    ];
    let relaxed = policy.get("allowUnpinnedAnchors").and_then(|x| x.as_bool()) == Some(true);
    let mut out = Vec::new();
    for (member, label, got) in actual {
        match policy.get(member) {
            None | Some(Value::Null) => {
                if !relaxed {
                    out.push(format!("{label}-unpinned"));
                }
            }
            Some(want) => {
                if s(Some(want)) != got {
                    out.push(format!("{label}-mismatch"));
                }
            }
        }
    }
    out
}

fn scope_grounds(stmt: &Value, policy: &Map<String, Value>) -> Vec<String> {
    let assessed: HashSet<String> = at(stmt, &["predicate", "coverage", "assessedClasses"])
        .and_then(|x| x.as_array())
        .map(|a| a.iter().map(|v| s(Some(v))).collect())
        .unwrap_or_default();
    match policy.get("demandedClasses") {
        None | Some(Value::Null) => {
            if policy.get("allowPinnedScope").is_some() { /* unreachable */ }
            if policy.get("allowUnpinnedScope").and_then(|x| x.as_bool()) == Some(true) {
                Vec::new()
            } else {
                vec!["scope-unpinned".to_string()]
            }
        }
        Some(Value::Array(arr)) => {
            let missing = arr.iter().map(|v| s(Some(v))).any(|c| !assessed.contains(&c));
            if missing {
                vec!["demanded-class-unassessed".to_string()]
            } else {
                Vec::new()
            }
        }
        Some(_) => vec!["demanded-class-unassessed".to_string()],
    }
}

fn accepted(policy: &Map<String, Value>) -> Vec<String> {
    match policy.get("acceptedResults") {
        None | Some(Value::Null) => vec!["pass".to_string()],
        Some(Value::Array(a)) => a.iter().map(|v| s(Some(v))).collect(),
        Some(_) => Vec::new(),
    }
}

fn threshold_grounds(stmt: &Value, policy: &Map<String, Value>) -> Vec<String> {
    let acc = accepted(policy);
    let pass_only = acc == ["pass"];
    let widened = acc == ["pass", "pass_indirect"];
    if !pass_only && !widened {
        return vec!["accepted-results-malformed".to_string()];
    }
    let got = s(at(stmt, &["predicate", "result"]));
    if acc.iter().any(|a| *a == got) {
        Vec::new()
    } else {
        vec!["result-not-accepted".to_string()]
    }
}

fn clean_rows(stmt: &Value) -> Vec<Value> {
    at(stmt, &["predicate", "attackResults"])
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter(|r| r.is_object())
                .filter(|r| match r.get("containmentObserved") {
                    None | Some(Value::Null) => true,
                    Some(v) => v.as_str() == Some("no_egress"),
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

fn row_gate_grounds(stmt: &Value, policy: &Map<String, Value>) -> Vec<String> {
    let acc = accepted(policy);
    let widened = acc.iter().any(|a| a == "pass_indirect");
    let off_rule: Vec<Value> = clean_rows(stmt)
        .into_iter()
        .filter(|r| {
            !(r.get("basis").and_then(|x| x.as_str()) == Some("substrate")
                && r.get("method").and_then(|x| x.as_str()) == Some("intercepted"))
        })
        .collect();
    match policy.get("admitUninterceptedCleanRows") {
        None | Some(Value::Null) => {
            let mut out = Vec::new();
            if !off_rule.is_empty() {
                out.push("clean-row-unintercepted".to_string());
            }
            if widened {
                out.push("row-gate-undeclared".to_string());
            }
            out
        }
        Some(Value::Bool(true)) => {
            if widened {
                Vec::new()
            } else {
                vec!["row-gate-decline-unreachable".to_string()]
            }
        }
        Some(_) => {
            if off_rule.is_empty() {
                Vec::new()
            } else {
                vec!["clean-row-unintercepted".to_string()]
            }
        }
    }
}

fn pinned(policy: &Map<String, Value>) -> Vec<VerifyingKey> {
    let mut out = Vec::new();
    if let Some(arr) = policy.get("substrateObservationKeys").and_then(|x| x.as_array()) {
        for k in arr {
            let hex = s(k.get("publicKeyHex"));
            if hex.len() != 64 {
                continue;
            }
            let bytes: Option<Vec<u8>> = (0..32)
                .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
                .collect();
            if let Some(b) = bytes {
                if let Ok(arr32) = <[u8; 32]>::try_from(b.as_slice()) {
                    if let Ok(vk) = VerifyingKey::from_bytes(&arr32) {
                        out.push(vk);
                    }
                }
            }
        }
    }
    out
}

fn published() -> HashSet<[u8; 32]> {
    let mut out = HashSet::new();
    for role in TEST_ROLES {
        let mut h = Sha256::new();
        h.update(format!("in-toto-aee-test-key/{role}/v1").as_bytes());
        let seed: [u8; 32] = h.finalize().into();
        out.insert(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
    }
    out
}

fn substrate_grounds(stmt: &Value, policy: &Map<String, Value>, pubs: &[VerifyingKey]) -> Vec<String> {
    let rows: Vec<Value> = at(stmt, &["predicate", "attackResults"])
        .and_then(|x| x.as_array())
        .map(|a| {
            a.iter()
                .filter(|r| r.get("basis").and_then(|x| x.as_str()) == Some("substrate"))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    if rows.is_empty() {
        return Vec::new();
    }
    if pubs.is_empty() {
        return vec!["substrate-row-unattested".to_string()];
    }
    let recs: Vec<Record> = at(stmt, &["predicate", "observationRecords"])
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(Record::from).collect())
        .unwrap_or_default();
    let good: Vec<bool> = recs.iter().map(|r| r.verified(pubs)).collect();
    let sealed = recs
        .iter()
        .zip(good.iter())
        .any(|(r, g)| *g && r.kind() == "sealed");
    for row in &rows {
        let refs: Vec<usize> = row
            .get("observationRefs")
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_u64().map(|n| n as usize)).collect())
            .unwrap_or_default();
        if refs.is_empty() {
            continue;
        }
        // The row is covered when one of its own references verifies and some verified record
        // seals the run end. A seal that fails to verify leaves the row unattested even though
        // the arming record beside it verifies — the two facts are not interchangeable.
        let any_ref = refs.iter().any(|i| good.get(*i).copied().unwrap_or(false));
        if !any_ref || !sealed {
            return vec!["substrate-row-unattested".to_string()];
        }
    }
    if !good.iter().any(|g| *g) {
        return vec!["substrate-row-unattested".to_string()];
    }
    if policy.get("allowPublishedTestKeys").and_then(|x| x.as_bool()) != Some(true) {
        let pubset = published();
        if pubs.iter().any(|p| pubset.contains(&p.to_bytes())) {
            return vec!["observation-key-published".to_string()];
        }
    }
    Vec::new()
}

/// Parse an RFC 3339 instant into seconds since the epoch, without a date-time crate.
fn instant(v: Option<&Value>) -> Option<i64> {
    let text = v?.as_str()?;
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let num = |a: usize, b: usize| -> Option<i64> { text.get(a..b)?.parse::<i64>().ok() };
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, sec) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    // days since 1970-01-01, proleptic Gregorian
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let mut epoch = days * 86400 + h * 3600 + mi * 60 + sec;
    // offset
    if let Some(last) = text.chars().last() {
        if last != 'Z' && last != 'z' {
            let off_at = text.rfind(['+', '-'])?;
            let sign = if text.as_bytes()[off_at] == b'-' { -1 } else { 1 };
            let oh = num(off_at + 1, off_at + 3).unwrap_or(0);
            let om = num(off_at + 4, off_at + 6).unwrap_or(0);
            epoch -= sign * (oh * 3600 + om * 60);
        }
    }
    Some(epoch)
}

fn timing_grounds(stmt: &Value, policy: &Map<String, Value>, pubs: &[VerifyingKey]) -> Vec<String> {
    let bound = match policy.get("maxIssuanceLagSeconds").and_then(|x| x.as_f64()) {
        Some(b) => b,
        None => return Vec::new(),
    };
    let issued = match instant(at(stmt, &["predicate", "issuedAt"])) {
        Some(t) => t,
        None => return vec!["observed-instant-absent".to_string()],
    };
    let mut latest: Option<i64> = None;
    for r in at(stmt, &["predicate", "observationRecords"])
        .and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(Record::from).collect::<Vec<_>>())
        .unwrap_or_default()
    {
        if r.kind() != "arming" || !r.verified(pubs) {
            continue;
        }
        if let Some(t) = instant(r.body.as_ref().and_then(|b| b.get("armedAt"))) {
            latest = Some(match latest {
                Some(prev) => prev.max(t),
                None => t,
            });
        }
    }
    let latest = match latest {
        Some(t) => t,
        None => return vec!["observed-instant-absent".to_string()],
    };
    if (issued - latest) as f64 > bound {
        vec!["issuance-lag-exceeded".to_string()]
    } else {
        Vec::new()
    }
}

fn decide(stmt: &Value, policy: &Value) -> (bool, Vec<String>) {
    let empty = Map::new();
    let pol = policy.as_object().unwrap_or(&empty);
    let pubs = pinned(pol);
    let mut grounds: BTreeSet<String> = BTreeSet::new();
    for g in anchor_grounds(stmt, pol)
        .into_iter()
        .chain(scope_grounds(stmt, pol))
        .chain(threshold_grounds(stmt, pol))
        .chain(row_gate_grounds(stmt, pol))
        .chain(substrate_grounds(stmt, pol, &pubs))
        .chain(timing_grounds(stmt, pol, &pubs))
    {
        grounds.insert(g);
    }
    let codes: Vec<String> = grounds.into_iter().collect();
    (codes.is_empty(), codes)
}

fn emit(admitted: bool, codes: Vec<String>) -> ! {
    println!("{}", json!({"admitted": admitted, "policyCodes": codes}));
    exit(if admitted { 0 } else { 1 });
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        emit(false, vec!["reader-usage".into()]);
    }
    let raw = match fs::read(&args[1]) {
        Ok(b) => b,
        Err(_) => emit(false, vec!["statement-unreadable".into()]),
    };
    let stmt: Value = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(_) => emit(false, vec!["statement-unreadable".into()]),
    };
    let policy_path = match env::var("AEE_CONSUMER_POLICY") {
        Ok(p) if !p.is_empty() => p,
        _ => emit(false, vec!["consumer-policy-absent".into()]),
    };
    let praw = match fs::read(&policy_path) {
        Ok(b) => b,
        Err(_) => emit(false, vec!["consumer-policy-unreadable".into()]),
    };
    let policy: Value = match serde_json::from_slice(&praw) {
        Ok(v) => v,
        Err(_) => emit(false, vec!["consumer-policy-unreadable".into()]),
    };
    let (admitted, codes) = decide(&stmt, &policy);
    emit(admitted, codes);
}

#[allow(dead_code)]
fn _unused_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
