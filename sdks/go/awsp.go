// Package awsp signs AWSP/1 commands and checks the resulting canonical receipts.
package awsp

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

type Object map[string]any

var ErrInvalid = errors.New("invalid AWSP message")
var ErrDenied = errors.New("AWSP permission denied")

func Digest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func valid(v any) bool {
	switch x := v.(type) {
	case nil, bool:
		return true
	case string:
		for _, r := range x {
			if r < 32 || r > 126 {
				return false
			}
		}
		return true
	case json.Number:
		n, err := x.Int64()
		return err == nil && n > -(1<<53) && n < 1<<53 && x.String() == strconv.FormatInt(n, 10)
	case []any:
		for _, item := range x {
			if !valid(item) {
				return false
			}
		}
		return true
	case map[string]any:
		for key, item := range x {
			if !valid(key) || !valid(item) {
				return false
			}
		}
		return true
	}
	return false
}

// Canonical normalizes typed structs to an object with sorted keys.
func Canonical(value any) ([]byte, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var obj any
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(&obj); err != nil || !valid(obj) {
		return nil, ErrInvalid
	}
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(obj); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

func Sign(key ed25519.PrivateKey, audience string, body Object, now, ttl int64) ([]byte, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	return sign(key, audience, body, now, ttl, hex.EncodeToString(nonce[:]))
}

func sign(key ed25519.PrivateKey, audience string, body Object, now, ttl int64, nonce string) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize || ttl < 1 || ttl > 120 {
		return nil, ErrInvalid
	}
	obj := Object{"v": "AWSP/1", "aud": audience, "body": body, "nonce": nonce,
		"iat": now, "exp": now + ttl, "kid": Digest(key.Public().(ed25519.PublicKey))}
	unsigned, err := Canonical(obj)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, append([]byte("AWSP/1\x00envelope\x00"), unsigned...))
	obj["sig"] = hex.EncodeToString(sig)
	return Canonical(obj)
}

type envelope struct {
	Version string `json:"v"`
	Aud     string `json:"aud"`
	Kid     string `json:"kid"`
	Iat     int64  `json:"iat"`
	Exp     int64  `json:"exp"`
	Sig     string `json:"sig"`
	Body    struct {
		Kind   string `json:"kind"`
		Record struct {
			Event  json.RawMessage `json:"event"`
			Digest string          `json:"digest"`
			Sig    string          `json:"sig"`
		} `json:"record"`
	} `json:"body"`
}

type Event struct {
	Timestamp   int64  `json:"timestamp"`
	CommandHash string `json:"command_hash"`
	PolicyHash  string `json:"policy_hash"`
	Kind        string `json:"kind"`
	Outcome     string `json:"outcome"`
	Code        string `json:"code"`
}

// VerifyReceipt takes the exact request bytes returned by Sign and the raw server response.
func VerifyReceipt(raw, request []byte, key ed25519.PublicKey, policy string, now int64) (Event, error) {
	var event Event
	var reply, req envelope
	if len(raw) > 262144 || len(key) != ed25519.PublicKeySize ||
		json.Unmarshal(raw, &reply) != nil || json.Unmarshal(request, &req) != nil {
		return event, ErrInvalid
	}
	var obj Object
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&obj) != nil {
		return event, ErrInvalid
	}
	canonical, err := Canonical(obj)
	if err != nil || !bytes.Equal(canonical, raw) {
		return event, ErrInvalid
	}
	delete(obj, "sig")
	unsigned, err := Canonical(obj)
	sig, sigErr := hex.DecodeString(reply.Sig)
	if err != nil || sigErr != nil || reply.Version != "AWSP/1" || reply.Kid != Digest(key) ||
		reply.Aud != req.Aud || reply.Body.Kind != "result" ||
		!ed25519.Verify(key, append([]byte("AWSP/1\x00envelope\x00"), unsigned...), sig) {
		return event, ErrInvalid
	}
	record := reply.Body.Record
	hash, err := hex.DecodeString(record.Digest)
	proof, sigErr := hex.DecodeString(record.Sig)
	if err != nil || sigErr != nil || Digest(record.Event) != record.Digest ||
		!ed25519.Verify(key, append([]byte("AWSP/1\x00audit\x00"), hash...), proof) ||
		json.Unmarshal(record.Event, &event) != nil {
		return Event{}, ErrInvalid
	}
	if event.Kind != req.Body.Kind || event.CommandHash != Digest(request) || event.PolicyHash != policy ||
		event.Timestamp != reply.Iat || req.Iat > reply.Iat || reply.Iat > now || now >= reply.Exp ||
		reply.Exp-reply.Iat > 30 {
		return Event{}, ErrInvalid
	}
	expected := "accepted"
	if event.Kind == "execute" {
		expected = "allow"
		if reply.Exp > req.Exp || reply.Exp-reply.Iat > 5 {
			return Event{}, ErrInvalid
		}
	}
	if event.Outcome != expected {
		return Event{}, fmt.Errorf("%w: %s", ErrDenied, event.Code)
	}
	return event, nil
}
