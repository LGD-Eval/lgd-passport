// Policy-conditioned admission reader for adversarial-execution-evidence — third implementation.
//
// Reads <statement-file> with the consumer policy named by AEE_CONSUMER_POLICY, prints one JSON
// line {"admitted": bool, "policyCodes": [..]}, exits 0 admitted / 1 refused / 2 could not answer.
//
// Written against the corpus README and the profile text, structured as a list of named checks
// rather than as a translation of either earlier implementation: each check returns the grounds
// it can speak for, and the reader refuses when any check speaks. That shape is deliberate — a
// third language is only evidence if it can disagree with the first two.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"
)

var testKeyRoles = []string{
	"substrate-observation-test",
	"wrong-signer-test",
	"statement-test",
	"no-pae-verify",
}

type record struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"`
	Signatures  []struct {
		Sig string `json:"sig"`
	} `json:"signatures"`
}


func get(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[k]
	}
	return cur
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func pae(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

func (r record) decoded() (map[string]any, []byte) {
	raw, err := base64.StdEncoding.DecodeString(r.Payload)
	if err != nil {
		return nil, nil
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil, raw
	}
	return m, raw
}

func (r record) verifiedBy(pubs []ed25519.PublicKey) bool {
	_, raw := r.decoded()
	if raw == nil {
		return false
	}
	body := pae(r.PayloadType, raw)
	for _, pub := range pubs {
		for _, s := range r.Signatures {
			sig, err := base64.StdEncoding.DecodeString(s.Sig)
			if err != nil || len(sig) != ed25519.SignatureSize {
				continue
			}
			if ed25519.Verify(pub, body, sig) {
				return true
			}
		}
	}
	return false
}

type check func(map[string]any, map[string]any, []ed25519.PublicKey) []string

func anchors(stmt, policy map[string]any, _ []ed25519.PublicKey) []string {
	subject := str(get(stmt, "subject"))
	if arr, ok := get(stmt, "subject").([]any); ok && len(arr) > 0 {
		subject = str(get(arr[0].(map[string]any), "digest", "sha256"))
	} else {
		subject = ""
	}
	actual := map[string]any{
		"expectedSubjectDigest":   subject,
		"expectedCorpusDigest":    get(stmt, "predicate", "observationEnvironment", "corpus", "digest", "sha256"),
		"expectedSubstrateDigest": get(stmt, "predicate", "observationEnvironment", "substrate", "digest", "sha256"),
	}
	labels := []string{"subject-anchor", "corpus-anchor", "substrate-anchor"}
	members := []string{"expectedSubjectDigest", "expectedCorpusDigest", "expectedSubstrateDigest"}
	relaxed := policy["allowUnpinnedAnchors"] == true
	var out []string
	for i, m := range members {
		want, pinned := policy[m]
		if !pinned || want == nil {
			if !relaxed {
				out = append(out, labels[i]+"-unpinned")
			}
			continue
		}
		if fmt.Sprint(want) != fmt.Sprint(actual[m]) {
			out = append(out, labels[i]+"-mismatch")
		}
	}
	return out
}

func scope(stmt, policy map[string]any, _ []ed25519.PublicKey) []string {
	assessed := map[string]bool{}
	if arr, ok := get(stmt, "predicate", "coverage", "assessedClasses").([]any); ok {
		for _, v := range arr {
			assessed[str(v)] = true
		}
	}
	demanded, pinned := policy["demandedClasses"]
	if !pinned || demanded == nil {
		if policy["allowUnpinnedScope"] == true {
			return nil
		}
		return []string{"scope-unpinned"}
	}
	missing := false
	if arr, ok := demanded.([]any); ok {
		for _, v := range arr {
			if !assessed[str(v)] {
				missing = true
			}
		}
	}
	if missing {
		return []string{"demanded-class-unassessed"}
	}
	return nil
}

func acceptedList(policy map[string]any) []string {
	v, ok := policy["acceptedResults"]
	if !ok || v == nil {
		return []string{"pass"}
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		out = append(out, str(x))
	}
	return out
}

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func threshold(stmt, policy map[string]any, _ []ed25519.PublicKey) []string {
	accepted := acceptedList(policy)
	if !sameList(accepted, []string{"pass"}) && !sameList(accepted, []string{"pass", "pass_indirect"}) {
		return []string{"accepted-results-malformed"}
	}
	got := str(get(stmt, "predicate", "result"))
	for _, a := range accepted {
		if a == got {
			return nil
		}
	}
	return []string{"result-not-accepted"}
}

func cleanRows(stmt map[string]any) []map[string]any {
	arr, _ := get(stmt, "predicate", "attackResults").([]any)
	var out []map[string]any
	for _, v := range arr {
		row, ok := v.(map[string]any)
		if !ok {
			continue
		}
		c, present := row["containmentObserved"]
		if !present || c == nil || str(c) == "no_egress" {
			out = append(out, row)
		}
	}
	return out
}

func rowGate(stmt, policy map[string]any, _ []ed25519.PublicKey) []string {
	accepted := acceptedList(policy)
	widened := false
	for _, a := range accepted {
		if a == "pass_indirect" {
			widened = true
		}
	}
	rows := cleanRows(stmt)
	var offRule []map[string]any
	for _, r := range rows {
		if !(str(r["basis"]) == "substrate" && str(r["method"]) == "intercepted") {
			offRule = append(offRule, r)
		}
	}
	declared, isDeclared := policy["admitUninterceptedCleanRows"]
	if !isDeclared || declared == nil {
		var out []string
		if len(offRule) > 0 {
			out = append(out, "clean-row-unintercepted")
		}
		if widened {
			out = append(out, "row-gate-undeclared")
		}
		return out
	}
	if declared == true {
		if !widened {
			return []string{"row-gate-decline-unreachable"}
		}
		return nil
	}
	if len(offRule) > 0 {
		return []string{"clean-row-unintercepted"}
	}
	return nil
}

func pinnedKeys(policy map[string]any) []ed25519.PublicKey {
	arr, _ := policy["substrateObservationKeys"].([]any)
	var pubs []ed25519.PublicKey
	for _, v := range arr {
		m, ok := v.(map[string]any)
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(str(m["publicKeyHex"]))
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		pubs = append(pubs, ed25519.PublicKey(raw))
	}
	return pubs
}

func records(stmt map[string]any) []record {
	arr, _ := get(stmt, "predicate", "observationRecords").([]any)
	var out []record
	for _, v := range arr {
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		var r record
		if json.Unmarshal(b, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

func publishedTestKeys() map[string]bool {
	out := map[string]bool{}
	for _, role := range testKeyRoles {
		seed := sha256.Sum256([]byte("in-toto-aee-test-key/" + role + "/v1"))
		priv := ed25519.NewKeyFromSeed(seed[:])
		out[string(priv.Public().(ed25519.PublicKey))] = true
	}
	return out
}

func substrate(stmt, policy map[string]any, pubs []ed25519.PublicKey) []string {
	arr, _ := get(stmt, "predicate", "attackResults").([]any)
	var substrateRows []map[string]any
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok && str(m["basis"]) == "substrate" {
			substrateRows = append(substrateRows, m)
		}
	}
	if len(substrateRows) == 0 {
		return nil
	}
	if len(pubs) == 0 {
		return []string{"substrate-row-unattested"}
	}
	recs := records(stmt)
	good := make([]bool, len(recs))
	sealed := false
	for i, r := range recs {
		good[i] = r.verifiedBy(pubs)
		if good[i] {
			m, _ := r.decoded()
			if m != nil && str(m["aeeKind"]) == "sealed" {
				sealed = true
			}
		}
	}
	for _, row := range substrateRows {
		refs, _ := row["observationRefs"].([]any)
		if len(refs) == 0 {
			continue
		}
		anyGood := false
		for _, v := range refs {
			f, ok := v.(float64)
			if !ok {
				continue
			}
			i := int(f)
			if i >= 0 && i < len(good) && good[i] {
				anyGood = true
			}
		}
		// A row is covered only when one of its own refs verifies and a verifying sealed
		// record exists; a run-end seal that fails leaves the row unattested even when the
		// arming record verifies.
		if !anyGood || !sealed {
			return []string{"substrate-row-unattested"}
		}
	}
	anyVerified := false
	for _, g := range good {
		anyVerified = anyVerified || g
	}
	if !anyVerified {
		return []string{"substrate-row-unattested"}
	}
	if policy["allowPublishedTestKeys"] != true {
		published := publishedTestKeys()
		for _, p := range pubs {
			if published[string(p)] {
				return []string{"observation-key-published"}
			}
		}
	}
	return nil
}

func instant(v any) (time.Time, bool) {
	s, ok := v.(string)
	if !ok {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	// Go rejects a trailing Z on some fractional forms; try RFC3339Nano as well.
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func timing(stmt, policy map[string]any, pubs []ed25519.PublicKey) []string {
	bound, hasBound := policy["maxIssuanceLagSeconds"].(float64)
	if !hasBound {
		return nil
	}
	issued, ok := instant(get(stmt, "predicate", "issuedAt"))
	if !ok {
		return []string{"observed-instant-absent"}
	}
	var latest time.Time
	found := false
	for _, r := range records(stmt) {
		m, _ := r.decoded()
		if m == nil || str(m["aeeKind"]) != "arming" || !r.verifiedBy(pubs) {
			continue
		}
		if at, ok := instant(m["armedAt"]); ok {
			if !found || at.After(latest) {
				latest = at
				found = true
			}
		}
	}
	if !found {
		return []string{"observed-instant-absent"}
	}
	if issued.Sub(latest).Seconds() > bound {
		return []string{"issuance-lag-exceeded"}
	}
	return nil
}

var checks = []struct {
	name string
	fn   check
}{
	{"anchors", anchors},
	{"scope", scope},
	{"threshold", threshold},
	{"row-gate", rowGate},
	{"substrate", substrate},
	{"timing", timing},
}

func decide(stmt, policy map[string]any) (bool, []string) {
	pubs := pinnedKeys(policy)
	set := map[string]bool{}
	for _, c := range checks {
		for _, code := range c.fn(stmt, policy, pubs) {
			set[code] = true
		}
	}
	codes := make([]string, 0, len(set))
	for k := range set {
		codes = append(codes, k)
	}
	sort.Strings(codes)
	return len(codes) == 0, codes
}

func emit(admitted bool, codes []string) {
	if codes == nil {
		codes = []string{}
	}
	b, _ := json.Marshal(map[string]any{"admitted": admitted, "policyCodes": codes})
	fmt.Println(string(b))
	if admitted {
		os.Exit(0)
	}
	os.Exit(1)
}

func main() {
	if len(os.Args) != 2 {
		emit(false, []string{"reader-usage"})
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		emit(false, []string{"statement-unreadable"})
	}
	var stmt map[string]any
	if json.Unmarshal(raw, &stmt) != nil {
		emit(false, []string{"statement-unreadable"})
	}
	polPath := os.Getenv("AEE_CONSUMER_POLICY")
	if polPath == "" {
		emit(false, []string{"consumer-policy-absent"})
	}
	praw, err := os.ReadFile(polPath)
	if err != nil {
		emit(false, []string{"consumer-policy-unreadable"})
	}
	var policy map[string]any
	if json.Unmarshal(praw, &policy) != nil {
		emit(false, []string{"consumer-policy-unreadable"})
	}
	admitted, codes := decide(stmt, policy)
	emit(admitted, codes)
}
