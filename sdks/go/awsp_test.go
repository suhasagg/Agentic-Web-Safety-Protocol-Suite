package awsp

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestConformance(t *testing.T) {
	data, err := os.ReadFile("../../specifications/conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture map[string]any
	if err = json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	req := fixture["request"].(map[string]any)
	seed := sha256.Sum256([]byte("public AWSP test operator"))
	key := ed25519.NewKeyFromSeed(seed[:])
	now := int64(fixture["now"].(float64))
	raw, err := sign(key, req["aud"].(string), req["body"].(map[string]any), now, 60, req["nonce"].(string))
	if err != nil || Digest(raw) != fixture["request_hash"] {
		t.Fatal("request vector mismatch", err)
	}
	pub, err := hex.DecodeString(fixture["server"].(string))
	if err != nil {
		t.Fatal(err)
	}
	reply, err := Canonical(fixture["reply"])
	if err != nil {
		t.Fatal(err)
	}
	policy := fixture["policy_hash"].(string)
	if _, err = VerifyReceipt(reply, raw, pub, policy, now); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyReceipt(reply, raw, pub, policy, now+30); err == nil {
		t.Fatal("stale receipt accepted")
	}
	if _, err = Canonical(Object{"amount": 1.2}); err == nil {
		t.Fatal("non-integer money")
	}
}
