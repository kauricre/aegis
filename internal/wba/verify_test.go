// Copied from github.com/TecharoHQ/samesame v1.0.0 (verify_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.
// Holds tests ported from Rust from github.com/cloudflare/web-bot-auth 0.9.0, Copyright (c) 2025 Cloudflare, Inc., Apache-2.0, and changed for Aegis.

package wba

import (
	"cmp"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/samesame"
	"github.com/dunglas/httpsfv"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/yaronf/httpsign"
)

// testRSAPSSPublic is the RFC 9421 B.1.2 public key used by Appendix E.1.
const testRSAPSSPublic = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAr4tmm3r20Wd/PbqvP1s2
+QEtvpuRaV8Yq40gjUR8y2Rjxa6dpG2GXHbPfvMs8ct+Lh1GH45x28Rw3Ry53mm+
oAXjyQ86OnDkZ5N8lYbggD4O3w6M6pAvLkhk95AndTrifbIFPNU8PPMO7OyrFAHq
gDsznjPFmTOtCEcN2Z1FpWgchwuYLPL+Wokqltd11nqqzi+bJ9cvSKADYdUAAN5W
Utzdpiy6LbTgSxP7ociU4Tn0g5I6aDZJ7A8Lzo0KSyZYoA485mqcO0GVAdVw9lq4
aOT9v6d+nb4bnNkQVklLQ3fVAvJm+xdDOp9LCNCN48V2pnDOkFV6+U9nV5oyc6XI
2wIDAQAB
-----END PUBLIC KEY-----`

const testAgentIdentifier = "https://signature-agent.test/.well-known/http-message-signatures-directory"

// mapResolver resolves lookups from a fixed map of directories by URL. A URL
// missing from the map counts as a 404, so the lookup moves on to its next
// URL.
type mapResolver struct {
	dirs map[string]*Directory
	err  error
}

func (m mapResolver) Resolve(_ context.Context, l Lookup) (*Directory, *url.URL, error) {
	if m.err != nil {
		return nil, nil, m.err
	}
	for _, u := range l.URLs {
		if d, ok := m.dirs[u.String()]; ok {
			return d, IdentifierOf(u), nil
		}
	}
	return nil, nil, errors.New("no such directory")
}

func directoryOf(t *testing.T, pubs ...crypto.PublicKey) *Directory {
	t.Helper()

	var d Directory
	for _, pub := range pubs {
		k, err := jwk.Import[jwk.Key](pub)
		if err != nil {
			t.Fatalf("jwk.Import: %v", err)
		}
		key, err := NewKey(k)
		if err != nil {
			t.Fatalf("NewKey: %v", err)
		}
		d.Keys = append(d.Keys, key)
	}
	return &d
}

func loadRSAPSSPublic(t *testing.T) crypto.PublicKey {
	t.Helper()

	block, _ := pem.Decode([]byte(testRSAPSSPublic))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("can't parse RSA-PSS key: %v", err)
	}
	return pub
}

func TestVerifyProtocolVectors(t *testing.T) {
	t.Parallel()

	edPub, _ := loadEd25519(t)
	rsaPub := loadRSAPSSPublic(t)
	resolver := mapResolver{dirs: map[string]*Directory{
		testAgentIdentifier: directoryOf(t, edPub, rsaPub),
	}}

	for _, tt := range []struct {
		name           string
		signatureAgent string
		signatureInput string
		signature      string
		wantKeyID      string
		now            time.Time
	}{
		{
			name:           "E.1.1 rsa-pss dictionary",
			signatureAgent: `agent2="https://signature-agent.test"`,
			signatureInput: `sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=4889289600;nonce="wcfPQPh7SzkvrIVvhD00vNk9PkxJNY2NVbYl2PVBB4zmUoluSwE7W6bPtF60QA3k8g06FU7PPCD+J58YofY1zg==";tag="web-bot-auth"`,
			signature:      `sig2=:gHzpLNeHaHIO19NaJH9YMW5dcVSi2s0wOMBr6p18vcofS106sfC4KBIS0/szPlBBd1vIcyQ88B6CTEWIhRAiVrb9zfX0mx1aG12CSGWcYkSirHeyTxhbuJvXd27ed6skWoy4PjXItq38936ivUQjfdIwXh1aX6HxkAC3vRnEdSNfntkLWeEuIQ5BLIOBGE39fSwg27Qjq6OVWYas/9/aFUr3HA34MXWYdp+//cvlEKDp3kRoLOw9ro0AOr6srHrTeEtxon2afcws1aZVSlPdd2fZSEIGmw9HAHLDCEkFTERu1gH2k/zIEqgy7CAYXI9E5slog0cLg/Vc6+f8gih33g==:`,
			wantKeyID:      "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA",
			now:            time.Unix(1735690000, 0),
		},
		{
			name:           "E.1.2 rsa-pss legacy string",
			signatureAgent: `"https://signature-agent.test"`,
			signatureInput: `sig2=("@authority" "signature-agent");created=1735689600;keyid="oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA";alg="rsa-pss-sha512";expires=1735693200;nonce="XSHtZVCThSIAksXsH9WBs6AtxtXC0eQGiIcUGSoJstFs8lAWakjhrfwzLhyjtme5iXMZvmFWqDEs6cT3Jf+BbQ==";tag="web-bot-auth"`,
			signature:      `sig2=:I1QWNzGXdP1a4dSvOHLCVOOanEYHDk+ZsVxM9MLX/p4ko69ghKwR5EOtAD96g7g4GWP7lmpM/jFAf9q8EFRDTPLjUXySwMv4YPgabv2LQihTJG2y8a2m6IGltyruwQNiqSJVUuRaG9+b17CGmAMFZh30X6GXLdQJrCARpeTqPwp2DC+a8haDE/VE5EruqzjA5/2mKwvrkzkSqeW5tOVtFwWRRHIOidquf/8Je6kM9mhgkg4arudLA5SL4wyyYE1jURIgcOl8agrfdJ5Def23DIRtiOLRa8jT9cpTLFAuFHN+mrZA/LH9h0gSIg1cPb+0cMASee5uku1KjWcFer7jWA==:`,
			wantKeyID:      "oD0HwocPBSfpNy5W3bpJeyFGY_IQ_YpqxSjQ3Yd-CLA",
			now:            time.Unix(1735690000, 0),
		},
		{
			name:           "E.2.1 ed25519 dictionary",
			signatureAgent: `agent2="https://signature-agent.test"`,
			signatureInput: `sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;nonce="n9p433xm+NJ3ph3upfBIGmsuwHw387YV7Q/F+6BSpGCVjYCqQw6rznNA8PVVLySrAWsv0hQtFioQb6E1YsauiA==";tag="web-bot-auth"`,
			signature:      `sig2=:RdNFx5Bj6au3YgAMQL/RzmUlZE8QZLIaXGRpw985hWnwPfMxT228NMk6ehRS1PSl4e8PhbNZACSanGdhEwYCCg==:`,
			wantKeyID:      testEd25519KeyID,
			now:            time.Unix(1735690000, 0),
		},
		{
			name:           "E.2.2 ed25519 legacy string",
			signatureAgent: `"https://signature-agent.test"`,
			signatureInput: `sig2=("@authority" "signature-agent");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="e8N7S2MFd/qrd6T2R3tdfAuuANngKI7LFtKYI/vowzk4lAZYadIX6wW25MwG7DCT9RUKAJ0qVkU0mEeLElW1qg==";tag="web-bot-auth"`,
			signature:      `sig2=:jdq0SqOwHdyHr9+r5jw3iYZH6aNGKijYp/EstF4RQTQdi5N5YYKrD+mCT1HA1nZDsi6nJKuHxUi/5Syp3rLWBA==:`,
			wantKeyID:      testEd25519KeyID,
			now:            time.Unix(1735690000, 0),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(VerifierOptions{
				Resolver: resolver,
				// E.1 signs with RSA-PSS, which is not accepted by default.
				Algorithms: []string{AlgMLDSA44, AlgEd25519, AlgRSAPSSSHA512},
				// E.x.1 are valid for about a century so they do not age.
				MaxValidity: 200 * 365 * 24 * time.Hour,
				Now:         func() time.Time { return tt.now },
			})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			r.Header.Set(HeaderSignatureAgent, tt.signatureAgent)
			r.Header.Set("Signature-Input", tt.signatureInput)
			r.Header.Set("Signature", tt.signature)

			res, err := v.Verify(r)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if res.KeyID != tt.wantKeyID {
				t.Errorf("keyid: want %s, got %s", tt.wantKeyID, res.KeyID)
			}
			if res.Identifier == nil || res.Identifier.String() != testAgentIdentifier {
				t.Errorf("identifier: want %s, got %v", testAgentIdentifier, res.Identifier)
			}
			if res.Label != "sig2" {
				t.Errorf("label: want sig2, got %s", res.Label)
			}
		})
	}
}

// architectureVector is one case of web_bot_auth_architecture_v2.json.
type architectureVector struct {
	Label          string          `json:"label"`
	TargetURL      string          `json:"target_url"`
	SignatureAgent *string         `json:"signature_agent"`
	SignatureInput string          `json:"signature_input"`
	Signature      string          `json:"signature"`
	Key            json.RawMessage `json:"key"`
	CreatedMs      int64           `json:"created_ms"`
}

// mldsa44Vectors returns the ML-DSA-44 cases of
// web_bot_auth_architecture_v2.json.
func mldsa44Vectors(t *testing.T) []architectureVector {
	t.Helper()
	return architectureVectors(t, "ML-DSA-44")
}

// architectureVectors returns the two cases of
// web_bot_auth_architecture_v2.json whose key has the JWK alg jwkAlg.
func architectureVectors(t *testing.T, jwkAlg string) []architectureVector {
	t.Helper()

	data, err := os.ReadFile("../../testdata/cloudflare/web_bot_auth_architecture_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var all []architectureVector
	if err := json.Unmarshal(data, &all); err != nil {
		t.Fatal(err)
	}
	var cases []architectureVector
	for _, c := range all {
		var key struct {
			Alg string `json:"alg"`
		}
		if err := json.Unmarshal(c.Key, &key); err != nil {
			t.Fatal(err)
		}
		if key.Alg == jwkAlg {
			cases = append(cases, c)
		}
	}
	if len(cases) != 2 {
		t.Fatalf("want 2 %s vectors, got %d", jwkAlg, len(cases))
	}
	return cases
}

// vectorPublicKey parses a vector's JWK and drops its private half, which
// NewKey refuses.
func vectorPublicKey(t *testing.T, raw json.RawMessage) jwk.Key {
	t.Helper()

	k, err := jwk.ParseKey(raw)
	if err != nil {
		t.Fatalf("jwk.ParseKey: %v", err)
	}
	pub, err := k.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	return pub
}

// The ML-DSA-44 half of test_mldsa44_and_dual_vectors in Cloudflare's
// web-bot-auth crate 0.9.0 (src/lib.rs). The case without Signature-Agent
// verifies with a static key, and the one with it through the directory.
func TestVerifyMLDSA44Vectors(t *testing.T) {
	t.Parallel()

	for _, c := range mldsa44Vectors(t) {
		pub := vectorPublicKey(t, c.Key)
		key, err := NewKey(pub)
		if err != nil {
			t.Fatalf("NewKey: %v", err)
		}
		raw, err := jwk.Export[any](pub)
		if err != nil {
			t.Fatalf("jwk.Export: %v", err)
		}

		v, err := NewVerifier(VerifierOptions{
			Resolver:   mapResolver{dirs: map[string]*Directory{testAgentIdentifier: {Keys: []Key{key}}}},
			StaticKeys: []crypto.PublicKey{raw},
			// The vector key is RFC 9881's published ML-DSA-44 key.
			AllowTestKeys: true,
			// The vectors are valid for about a century so they do not age.
			MaxValidity: 200 * 365 * 24 * time.Hour,
			Now:         func() time.Time { return time.UnixMilli(c.CreatedMs) },
		})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}

		request := func(signature string) *http.Request {
			r := httptest.NewRequest(http.MethodGet, c.TargetURL, nil)
			if c.SignatureAgent != nil {
				r.Header.Set(HeaderSignatureAgent, *c.SignatureAgent)
			}
			r.Header.Set("Signature-Input", c.SignatureInput)
			r.Header.Set("Signature", signature)
			return r
		}

		t.Run(c.Label, func(t *testing.T) {
			t.Parallel()

			res, err := v.Verify(request(c.Signature))
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if res.KeyID != key.ID {
				t.Errorf("keyid: want %s, got %s", key.ID, res.KeyID)
			}
			switch {
			case c.SignatureAgent == nil && res.Identifier != nil:
				t.Errorf("identifier: want none, got %s", res.Identifier)
			case c.SignatureAgent != nil && (res.Identifier == nil || res.Identifier.String() != testAgentIdentifier):
				t.Errorf("identifier: want %s, got %v", testAgentIdentifier, res.Identifier)
			}
		})

		t.Run(c.Label+" tampered", func(t *testing.T) {
			t.Parallel()

			_, err := v.Verify(request(flipSignatureByte(t, c.Signature, c.Label)))
			if !errors.Is(err, ErrBadSignature) || OutcomeOf(err) != OutcomeInvalid {
				t.Errorf("want invalid %v, got %v", ErrBadSignature, err)
			}
		})
	}
}

// flipSignatureByte returns signature, a Signature field value, with one byte
// of label's signature changed. The signature keeps its length, so it fails
// only at the cryptographic comparison.
func flipSignatureByte(t *testing.T, signature, label string) string {
	t.Helper()

	d, err := httpsfv.UnmarshalDictionary([]string{signature})
	if err != nil {
		t.Fatalf("UnmarshalDictionary: %v", err)
	}
	m, _ := d.Get(label)
	item, _ := m.(httpsfv.Item)
	b, ok := item.Value.([]byte)
	if !ok {
		t.Fatalf("no signature %s in %s", label, signature)
	}
	b = slices.Clone(b)
	b[0] ^= 1
	d.Add(label, httpsfv.NewItem(b))
	out, err := httpsfv.Marshal(d)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return out
}

// withCopy returns field, a Signature or Signature-Input value, with the
// member label also added under the label to.
func withCopy(t *testing.T, field, label, to string) string {
	t.Helper()

	d, err := httpsfv.UnmarshalDictionary([]string{field})
	if err != nil {
		t.Fatalf("UnmarshalDictionary: %v", err)
	}
	m, ok := d.Get(label)
	if !ok {
		t.Fatalf("no member %s in %s", label, field)
	}
	d.Add(to, m)
	out, err := httpsfv.Marshal(d)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	return out
}

// checkLabel fails t unless the signature that res or err describes has the
// label want.
func checkLabel(t *testing.T, res *Result, err error, want string) {
	t.Helper()

	var got string
	var verr *VerifyError
	switch {
	case res != nil:
		got = res.Label
	case errors.As(err, &verr):
		got = verr.Label
	}
	if got != want {
		t.Errorf("label: want %q, got %q", want, got)
	}
}

// The RSA-PSS half of test_mldsa44_and_dual_vectors in Cloudflare's
// web-bot-auth crate 0.9.0 (src/lib.rs). The crate skips these vectors,
// because it verifies RSA-PSS only with a crypto backend of the caller's.
// Aegis verifies them when Algorithms lists rsa-pss-sha512.
func TestVerifyRSAPSSVectors(t *testing.T) {
	t.Parallel()

	for _, c := range architectureVectors(t, "PS512") {
		pub := vectorPublicKey(t, c.Key)
		key, err := NewKey(pub)
		if err != nil {
			t.Fatalf("NewKey: %v", err)
		}
		raw, err := jwk.Export[any](pub)
		if err != nil {
			t.Fatalf("jwk.Export: %v", err)
		}

		for _, tt := range []struct {
			name        string
			algorithms  []string
			wantOutcome Outcome
			err         error
		}{
			{name: "default algorithms", wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm},
			{name: "rsa-pss-sha512 listed", algorithms: []string{AlgMLDSA44, AlgEd25519, AlgRSAPSSSHA512}, wantOutcome: OutcomeVerified},
		} {
			t.Run(c.Label+" "+tt.name, func(t *testing.T) {
				t.Parallel()

				v, err := NewVerifier(VerifierOptions{
					Resolver:   mapResolver{dirs: map[string]*Directory{testAgentIdentifier: {Keys: []Key{key}}}},
					StaticKeys: []crypto.PublicKey{raw},
					// The vector key is RFC 9421's published RSA-PSS key.
					AllowTestKeys: true,
					Algorithms:    tt.algorithms,
					MaxValidity:   200 * 365 * 24 * time.Hour,
					Now:           func() time.Time { return time.UnixMilli(c.CreatedMs) },
				})
				if err != nil {
					t.Fatalf("NewVerifier: %v", err)
				}

				r := httptest.NewRequest(http.MethodGet, c.TargetURL, nil)
				if c.SignatureAgent != nil {
					r.Header.Set(HeaderSignatureAgent, *c.SignatureAgent)
				}
				r.Header.Set("Signature-Input", c.SignatureInput)
				r.Header.Set("Signature", c.Signature)

				_, err = v.Verify(r)
				if got := OutcomeOf(err); got != tt.wantOutcome {
					t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
				}
				if tt.err != nil && !errors.Is(err, tt.err) {
					t.Errorf("error: want %v, got %v", tt.err, err)
				}
			})
		}
	}
}

// dualVector is one case of web_bot_auth_dual_signature_v1.json.
type dualVector struct {
	Name           string  `json:"name"`
	TargetURL      string  `json:"target_url"`
	SignatureInput string  `json:"signature_input"`
	Signature      string  `json:"signature"`
	SignatureAgent *string `json:"signature_agent"`
	Signatures     []struct {
		Label string          `json:"label"`
		Key   json.RawMessage `json:"key"`
	} `json:"signatures"`
	CreatedMs int64 `json:"created_ms"`
}

// The dual-signature half of test_mldsa44_and_dual_vectors, and
// test_dual_vectors_with_partial_keyring, in Cloudflare's web-bot-auth crate
// 0.9.0 (src/lib.rs). In each vector, sig1 is an Ed25519 signature and sig2 an
// ML-DSA-44 one.
func TestVerifyDualSignatureVectors(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../testdata/cloudflare/web_bot_auth_dual_signature_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []dualVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 2 {
		t.Fatalf("want 2 vectors, got %d", len(vectors))
	}

	for _, c := range vectors {
		keys := map[string]Key{}
		for _, s := range c.Signatures {
			k, err := NewKey(vectorPublicKey(t, s.Key))
			if err != nil {
				t.Fatalf("NewKey: %v", err)
			}
			keys[s.Label] = k
		}
		noCreated := strings.Replace(c.SignatureInput, `;created=1735689600;keyid="XqS8`, `;keyid="XqS8`, 1)
		if noCreated == c.SignatureInput {
			t.Fatal("sig2 has no created to remove")
		}
		both := []string{"sig1", "sig2"}

		for _, tt := range []struct {
			name        string
			algorithms  []string
			keys        []string // the labels whose key the verifier has
			input, sig  string   // empty keeps the vector's
			wantOutcome Outcome
			err         error
			wantLabel   string
		}{
			{name: "default algorithms", keys: both, wantOutcome: OutcomeVerified, wantLabel: "sig2"},
			{name: "ed25519 first", algorithms: []string{AlgEd25519, AlgMLDSA44}, keys: both, wantOutcome: OutcomeVerified, wantLabel: "sig1"},
			{name: "ed25519 only", algorithms: []string{AlgEd25519}, keys: both, wantOutcome: OutcomeVerified, wantLabel: "sig1"},
			{name: "sig2 tampered", keys: both, sig: flipSignatureByte(t, c.Signature, "sig2"), wantOutcome: OutcomeInvalid, err: ErrBadSignature, wantLabel: "sig2"},
			{name: "sig2 without created", keys: both, input: noCreated, wantOutcome: OutcomeInvalid, err: ErrProfile, wantLabel: "sig2"},
			// The crate's parse_with_keyring skips a signature whose key it
			// lacks. Aegis selects as parse_with_algorithms does, before it
			// looks up any key.
			{name: "only the Ed25519 key", keys: []string{"sig1"}, wantOutcome: OutcomeUnverified, err: ErrKeyUnknown, wantLabel: "sig2"},
			{name: "no key", wantOutcome: OutcomeUnverified, err: ErrKeyUnknown, wantLabel: "sig2"},
			{
				name: "sig1 copied as dup, ed25519 only", algorithms: []string{AlgEd25519}, keys: both,
				input: withCopy(t, c.SignatureInput, "sig1", "dup"), sig: withCopy(t, c.Signature, "sig1", "dup"),
				wantOutcome: OutcomeInvalid, err: ErrAmbiguous,
			},
			{
				name: "sig1 copied as dup, default algorithms", keys: both,
				input: withCopy(t, c.SignatureInput, "sig1", "dup"), sig: withCopy(t, c.Signature, "sig1", "dup"),
				wantOutcome: OutcomeVerified, wantLabel: "sig2",
			},
		} {
			t.Run(c.Name+" "+tt.name, func(t *testing.T) {
				t.Parallel()

				dir := &Directory{}
				var static []crypto.PublicKey
				for _, label := range tt.keys {
					dir.Keys = append(dir.Keys, keys[label])
					raw, err := jwk.Export[any](keys[label].JWK)
					if err != nil {
						t.Fatalf("jwk.Export: %v", err)
					}
					static = append(static, raw)
				}
				v, err := NewVerifier(VerifierOptions{
					Resolver:   mapResolver{dirs: map[string]*Directory{testAgentIdentifier: dir}},
					StaticKeys: static,
					// The vector keys are the published RFC 9421 and RFC 9881
					// test keys.
					AllowTestKeys: true,
					Algorithms:    tt.algorithms,
					MaxValidity:   200 * 365 * 24 * time.Hour,
					Now:           func() time.Time { return time.UnixMilli(c.CreatedMs) },
				})
				if err != nil {
					t.Fatalf("NewVerifier: %v", err)
				}

				r := httptest.NewRequest(http.MethodGet, c.TargetURL, nil)
				if c.SignatureAgent != nil {
					r.Header.Set(HeaderSignatureAgent, *c.SignatureAgent)
				}
				r.Header.Set("Signature-Input", cmp.Or(tt.input, c.SignatureInput))
				r.Header.Set("Signature", cmp.Or(tt.sig, c.Signature))

				res, err := v.Verify(r)
				if got := OutcomeOf(err); got != tt.wantOutcome {
					t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
				}
				if tt.err != nil && !errors.Is(err, tt.err) {
					t.Errorf("error: want %v, got %v", tt.err, err)
				}
				checkLabel(t, res, err, tt.wantLabel)
				if res != nil && c.SignatureAgent != nil && (res.Identifier == nil || res.Identifier.String() != testAgentIdentifier) {
					t.Errorf("identifier: want %s, got %v", testAgentIdentifier, res.Identifier)
				}
			})
		}
	}
}

// Signature selection follows parse_with_algorithms of Cloudflare's
// web-bot-auth crate 0.9.0 (src/lib.rs). sig1 is the crate's StandardTestVector.
// Every other signature names the key "unknown" and has placeholder bytes, so
// a request on which one is selected fails after selection with its label.
func TestVerifySelection(t *testing.T) {
	t.Parallel()

	pub, _ := loadEd25519(t)
	const (
		in  = stdSignatureInput
		sig = stdSignature
	)
	other := func(label, params string) string {
		return label + `=("@authority");created=1735689600;keyid="unknown";expires=1735693200;tag="web-bot-auth"` + params
	}
	withAlg := func(alg string) string {
		return strings.Replace(in, `;alg="ed25519"`, alg, 1)
	}
	withRSA := []string{AlgMLDSA44, AlgEd25519, AlgRSAPSSSHA512}

	for _, tt := range []struct {
		name          string
		algorithms    []string
		maxSignatures int
		input, sig    []string
		wantOutcome   Outcome
		err           error
		wantLabel     string
	}{
		{name: "lone signature", input: []string{in}, sig: []string{sig}, wantOutcome: OutcomeVerified, wantLabel: "sig1"},
		// test_verifying_checks_alg_against_key. The crate's parse gives
		// UnsupportedAlgorithm(RsaPssSha512), and its verify
		// AlgorithmMismatch once RSA-PSS is accepted.
		{name: "known alg not accepted", input: []string{withAlg(`;alg="rsa-pss-sha512"`)}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm},
		{name: "accepted alg that is not the key's", algorithms: withRSA, input: []string{withAlg(`;alg="rsa-pss-sha512"`)}, sig: []string{sig}, wantOutcome: OutcomeInvalid, err: ErrProfile, wantLabel: "sig1"},
		{name: "unknown alg", input: []string{withAlg(`;alg="foo"`)}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm},
		{name: "alg removed", input: []string{withAlg("")}, sig: []string{sig}, wantOutcome: OutcomeInvalid, err: ErrBadSignature, wantLabel: "sig1"},

		{name: "default alg that is not the key's", input: []string{withAlg(`;alg="ml-dsa-44"`)}, sig: []string{sig}, wantOutcome: OutcomeInvalid, err: ErrProfile, wantLabel: "sig1"},
		{name: "empty alg", input: []string{withAlg(`;alg=""`)}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm},
		{name: "alg is not a String", input: []string{withAlg(`;alg=1`)}, sig: []string{sig}, wantOutcome: OutcomeInvalid, err: ErrMalformedSignature},
		{name: "alg of another signature is not a String", input: []string{in + ", " + other("sig2", ";alg=1")}, sig: []string{sig + ", sig2=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrMalformedSignature},
		{name: "alg not accepted", algorithms: []string{AlgMLDSA44}, input: []string{in}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm},
		{name: "no alg and the key's algorithm not accepted", algorithms: []string{AlgMLDSA44}, input: []string{withAlg("")}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrUnsupportedAlgorithm, wantLabel: "sig1"},
		// test_missing_tags_break_web_bot_auth
		{name: "no web-bot-auth tag", input: []string{strings.Replace(in, `tag="web-bot-auth"`, `tag="not-web-bot-auth"`, 1)}, sig: []string{sig}, wantOutcome: OutcomeUnverified, err: ErrNoSignature},

		// A signature whose alg is not accepted is no candidate, so the
		// other one is selected, with or without alg.
		{name: "other signature's alg not accepted", input: []string{in, other("sig2", `;alg="rsa-pss-sha512"`)}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeVerified, wantLabel: "sig1"},
		{name: "no alg beside an alg not accepted", input: []string{withAlg(""), other("sig2", `;alg="rsa-pss-sha512"`)}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrBadSignature, wantLabel: "sig1"},
		{name: "other signature without alg", input: []string{in, other("sig2", "")}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrAmbiguous},
		{name: "other signature with the same alg", input: []string{in, other("sig2", `;alg="ed25519"`)}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrAmbiguous},
		{name: "other signature with a preferred alg", input: []string{in, other("sig2", `;alg="ml-dsa-44"`)}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeUnverified, err: ErrKeyUnknown, wantLabel: "sig2"},
		{name: "two signatures with the preferred alg", input: []string{in, other("sig2", `;alg="ml-dsa-44"`), other("sig3", `;alg="ml-dsa-44"`)}, sig: []string{sig, "sig2=:AA==:", "sig3=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrAmbiguous},
		// The crate stops at the best rank, so a tie below it is never
		// looked at.
		{name: "tie below the preferred alg", input: []string{in, other("sig2", `;alg="ml-dsa-44"`), other("sig3", `;alg="ed25519"`)}, sig: []string{sig, "sig2=:AA==:", "sig3=:AA==:"}, wantOutcome: OutcomeUnverified, err: ErrKeyUnknown, wantLabel: "sig2"},
		{name: "preference follows the list", algorithms: []string{AlgEd25519, AlgMLDSA44}, input: []string{in, other("sig2", `;alg="ml-dsa-44"`)}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeVerified, wantLabel: "sig1"},
		{name: "max_signatures before selection", maxSignatures: 1, input: []string{in, other("sig2", "")}, sig: []string{sig, "sig2=:AA==:"}, wantOutcome: OutcomeInvalid, err: ErrTooManySignatures},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(VerifierOptions{
				StaticKeys:    []crypto.PublicKey{pub},
				AllowTestKeys: true,
				Algorithms:    tt.algorithms,
				MaxSignatures: tt.maxSignatures,
				Now:           func() time.Time { return time.Unix(1735689660, 0) },
			})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			for _, line := range tt.input {
				r.Header.Add("Signature-Input", line)
			}
			for _, line := range tt.sig {
				r.Header.Add("Signature", line)
			}

			res, err := v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
			checkLabel(t, res, err, tt.wantLabel)
		})
	}
}

// Coverage rules of validate_wba_innerlist in Cloudflare's web-bot-auth crate
// 0.9.0 (src/lib.rs). The signatures are placeholders, because each request
// fails before the cryptographic check.
func TestVerifyCoverage(t *testing.T) {
	t.Parallel()

	pub, _ := loadEd25519(t)
	v, err := NewVerifier(VerifierOptions{
		StaticKeys:    []crypto.PublicKey{pub},
		AllowTestKeys: true,
		Now:           func() time.Time { return time.Unix(1735689660, 0) },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	const params = `;created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";expires=1735693200;tag="web-bot-auth"`
	for _, tt := range []struct {
		name       string
		input, sig string
		err        error
	}{
		{name: "@authority with a parameter", input: `sig1=("@authority";req)` + params, sig: "sig1=:AA==:", err: ErrProfile},
		{name: "@target-uri with a parameter", input: `sig1=("@target-uri";req)` + params, sig: "sig1=:AA==:", err: ErrProfile},
		{
			name:  "nested signature without its Signature-Input member",
			input: `agent=("@authority" "@path"), sig1=("@authority" "@path" "signature";key="agent")` + params,
			sig:   "agent=:AQ==:, sig1=:AA==:",
			err:   ErrProfile,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			r.Header.Set("Signature-Input", tt.input)
			r.Header.Set("Signature", tt.sig)

			_, err := v.Verify(r)
			if OutcomeOf(err) != OutcomeInvalid || !errors.Is(err, tt.err) {
				t.Errorf("want invalid %v, got %v", tt.err, err)
			}
		})
	}
}

// checks_nested_coverage_and_selects_the_outer_signature_agent of Cloudflare's
// web-bot-auth crate 0.9.0 (src/lib.rs). The member chosen is checked in
// TestSignatureAgentMember.
func TestCheckNestedCoverage(t *testing.T) {
	t.Parallel()

	const (
		a        = `"signature-agent";key="agent"`
		b        = `"signature-agent";key="browser"`
		s        = `"signature";key="agent"`
		i        = `"signature-input";key="agent"`
		agent    = `("@authority" "@path" "signature-agent";key="agent")`
		browserP = `;created=1735689600;expires=1735693200;keyid="test";tag="web-bot-auth"`
	)
	for _, tt := range []struct {
		name       string
		agent      string // the agent member, agent when empty
		components string // covered by browser after "@authority"
		err        error
	}{
		{name: "nested coverage", components: a + " " + b + " " + s + " " + i + ` "@path"`},
		{name: "nested coverage in another order", components: b + " " + a + " " + i + " " + s + ` "@path"`},
		{name: "Signature-Input member not covered", components: a + " " + b + " " + s + ` "@path"`, err: ErrProfile},
		{name: "component of the nested signature not covered", components: a + " " + b + " " + s + " " + i, err: ErrProfile},

		{name: "nested signature without a Signature-Input member", components: `"signature";key="missing"`, err: ErrProfile},
		{name: "nested signature that is not an inner list", agent: "?1", components: s + " " + i, err: ErrProfile},
		{name: "signature named in another case", components: `"Signature";key="agent" "@path" ` + a, err: ErrProfile},
		{name: "signature with another parameter beside key", components: `"signature";key="agent";req`},
		// The crate drops a false Boolean before it counts the parameters.
		{name: "signature with a false Boolean beside key", components: `"signature";key="agent";req=?0`, err: ErrProfile},
		// The crate compares parameters as sets.
		{name: "parameters in another order", agent: `("@authority" "x";req;tr)`, components: `"x";tr;req ` + s + " " + i},
		{name: "parameter with another value", agent: `("@authority" "x";req=1)`, components: `"x";req=2 ` + s + " " + i, err: ErrProfile},
		{name: "extra parameter", agent: `("@authority" "x";req)`, components: `"x";req;tr ` + s + " " + i, err: ErrProfile},
		{name: "Token and String", agent: `("@authority" x)`, components: `"x" ` + s + " " + i, err: ErrProfile},
		{name: "Integer and String parameter", agent: `("@authority" "x";req=1)`, components: `"x";req="1" ` + s + " " + i, err: ErrProfile},
		{name: "Integer and Decimal parameter", agent: `("@authority" "x";req=1)`, components: `"x";req=1.0 ` + s + " " + i, err: ErrProfile},
		{name: "true Boolean and String parameter", agent: `("@authority" "x";req)`, components: `"x";req="?1" ` + s + " " + i, err: ErrProfile},
		{name: "separator inside a String parameter", agent: `("@authority" "x";req="1;tr")`, components: `"x";req="1";tr ` + s + " " + i, err: ErrProfile},
		{name: "Decimal written with another number of digits", agent: `("@authority" "x";req=1.5)`, components: `"x";req=1.50 ` + s + " " + i},
		// Decimals compare with ==, which holds for -0.0 and 0.0.
		{name: "Decimal zero with another sign", agent: `("@authority" "x";req=-0.0)`, components: `"x";req=0.0 ` + s + " " + i},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			sigInputs, err := httpsfv.UnmarshalDictionary([]string{
				"agent=" + cmp.Or(tt.agent, agent) + `, browser=("@authority" ` + tt.components + ")" + browserP,
			})
			if err != nil {
				t.Fatalf("UnmarshalDictionary: %v", err)
			}
			err = checkNestedCoverage(sigInputs, "browser")
			switch {
			case tt.err == nil && err != nil:
				t.Errorf("want no error, got %v", err)
			case tt.err != nil && !errors.Is(err, tt.err):
				t.Errorf("want %v, got %v", tt.err, err)
			}
		})
	}
}

// Guards against nested coverage looking up each component of the covered
// signature with a scan of the covering one. That made Verify quadratic in the
// header size before any key or signature is checked, so 50,000 components
// took 26 seconds of CPU in every mode. The linear check takes well under a
// second even with the race detector. The test is not parallel so that other
// tests do not slow it.
func TestVerifyNestedCoverageIsLinear(t *testing.T) {
	v, err := NewVerifier(VerifierOptions{})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	components := make([]string, 50000)
	for n := range components {
		components[n] = fmt.Sprintf(`"x%d"`, n)
	}
	list := strings.Join(components, " ")
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r.Header.Set("Signature-Input", `sig1=("@authority" "signature";key="k" "signature-input";key="k" `+list+`);created=1735689600;expires=1735693200;keyid="test";tag="web-bot-auth", k=(`+list+")")
	r.Header.Set("Signature", "sig1=:AA==:, k=:AA==:")

	start := time.Now()
	_, err = v.Verify(r)
	elapsed := time.Since(start)
	// Expiry is checked after nested coverage, so this error shows the check
	// passed.
	if !errors.Is(err, ErrExpired) {
		t.Errorf("want %v, got %v", ErrExpired, err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Verify took %s for 50,000 nested components", elapsed)
	}
	t.Logf("Verify took %s for 50,000 nested components", elapsed)
}

func TestVerifyComponentLimit(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	v, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{key.Public()}})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	for _, tt := range []struct {
		components  int
		wantOutcome Outcome
		err         error
	}{
		{components: 64, wantOutcome: OutcomeVerified},
		{components: 65, wantOutcome: OutcomeInvalid, err: ErrProfile},
	} {
		t.Run(fmt.Sprint(tt.components), func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			fields := httpsign.NewFields().AddHeader("@authority")
			for n := range tt.components - 1 {
				name := fmt.Sprintf("x%d", n)
				r.Header.Set(name, "1")
				fields.AddHeader(name)
			}
			signCustom(t, r, key, "sig1",
				httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(mustThumbprint(t, key.Public())).SetExpiresAfter(60), fields)

			_, err := v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
		})
	}
}

// Guards against httpsign v0.7.1 comparing each covered component with every
// other one before it checks the signature. A request with 100,000 components
// and a known keyid took 28 seconds of CPU without a valid signature. The test
// is not parallel so that other tests do not slow it.
func TestVerifyManyComponentsIsFast(t *testing.T) {
	key := mustGenerate(t, "ed25519")
	v, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{key.Public()}})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	components := make([]string, 100000)
	for n := range components {
		components[n] = fmt.Sprintf(`"x%d"`, n)
	}
	now := time.Now().Unix()
	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	r.Header.Set("Signature-Input", fmt.Sprintf(`sig1=("@authority" %s);created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`,
		strings.Join(components, " "), now, now+60, mustThumbprint(t, key.Public())))
	r.Header.Set("Signature", "sig1=:AA==:")

	start := time.Now()
	_, err = v.Verify(r)
	elapsed := time.Since(start)
	if !errors.Is(err, ErrProfile) {
		t.Errorf("want %v, got %v", ErrProfile, err)
	}
	if elapsed > 5*time.Second {
		t.Errorf("Verify took %s for 100,000 components", elapsed)
	}
	t.Logf("Verify took %s for 100,000 components", elapsed)
}

// The time checks keep samesame's clock_skew and max_validity, which
// Cloudflare's web-bot-auth crate 0.9.0 does not have. Otherwise they follow
// the crate. created is checked first, then expires, both before the key is
// looked up and before the cryptographic check. A signature is expired from
// the instant expires names, here moved by the skew.
func TestVerifyTimeWindow(t *testing.T) {
	t.Parallel()

	pub, _ := loadEd25519(t)
	created, expires := time.Unix(1735689600, 0), time.Unix(1735693200, 0)
	for _, tt := range []struct {
		name        string
		now         time.Time // time.Now when zero
		skew        time.Duration
		noKey       bool
		input, sig  string // empty keeps the StandardTestVector's
		wantOutcome Outcome
		err         error
	}{
		{name: "created less the skew", now: created.Add(-time.Minute), wantOutcome: OutcomeVerified},
		{name: "a nanosecond before created less the skew", now: created.Add(-time.Minute - time.Nanosecond), wantOutcome: OutcomeInvalid, err: ErrNotYetValid},
		{name: "a nanosecond before expires plus the skew", now: expires.Add(time.Minute - time.Nanosecond), wantOutcome: OutcomeVerified},
		{name: "expires plus the skew", now: expires.Add(time.Minute), wantOutcome: OutcomeInvalid, err: ErrExpired},
		{name: "within the second expires names, with a nanosecond of skew", now: expires.Add(500 * time.Millisecond), skew: time.Nanosecond, wantOutcome: OutcomeInvalid, err: ErrExpired},
		// test_verifying_as_web_bot_auth
		{name: "expired long ago", wantOutcome: OutcomeInvalid, err: ErrExpired},
		// test_verify_rejects_created_in_the_future
		{name: "created an hour ahead", now: created.Add(-time.Hour), wantOutcome: OutcomeInvalid, err: ErrNotYetValid},
		{
			name:        "created checked before expires",
			now:         time.Unix(1735650000, 0),
			input:       `sig1=("@authority");created=1735693200;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735600000;tag="web-bot-auth"`,
			wantOutcome: OutcomeInvalid,
			err:         ErrNotYetValid,
		},
		{name: "time checked before the signature", now: expires.Add(time.Hour), sig: flipSignatureByte(t, stdSignature, "sig1"), wantOutcome: OutcomeInvalid, err: ErrExpired},
		{name: "time checked before the key", now: expires.Add(time.Hour), noKey: true, wantOutcome: OutcomeInvalid, err: ErrExpired},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			opts := VerifierOptions{AllowTestKeys: true, ClockSkew: tt.skew}
			if !tt.noKey {
				opts.StaticKeys = []crypto.PublicKey{pub}
			}
			if !tt.now.IsZero() {
				opts.Now = func() time.Time { return tt.now }
			}
			v, err := NewVerifier(opts)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			r.Header.Set("Signature-Input", cmp.Or(tt.input, stdSignatureInput))
			r.Header.Set("Signature", cmp.Or(tt.sig, stdSignature))

			_, err = v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
		})
	}
}

// signCustom signs r with httpsign directly, for requests Signer would never
// produce.
func signCustom(t *testing.T, r *http.Request, key crypto.Signer, label string, cfg *httpsign.SignConfig, fields *httpsign.Fields) {
	t.Helper()

	newS, err := signerFunc(key)
	if err != nil {
		t.Fatalf("signerFunc: %v", err)
	}
	s, err := newS(cfg, *fields)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	in, sig, err := httpsign.SignRequest(label, *s, r)
	if err != nil {
		t.Fatalf("SignRequest: %v", err)
	}
	r.Header.Add("Signature-Input", in)
	r.Header.Add("Signature", sig)
}

type failingNonceStore struct{}

func (failingNonceStore) CheckAndRecord(context.Context, string, string, time.Time) (bool, error) {
	return false, errors.New("database on fire")
}

func TestVerify(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	other := mustGenerate(t, "ed25519")
	keyID := mustThumbprint(t, key.Public())
	good := mapResolver{dirs: map[string]*Directory{testAgentIdentifier: directoryOf(t, key.Public())}}

	// sign returns a request signed by a default Signer for key.
	sign := func(t *testing.T, opts samesame.SignerOptions) *http.Request {
		t.Helper()
		if opts.AgentOrigin == "" {
			opts.AgentOrigin = testAgentOrigin
		}
		s, err := samesame.NewSigner(key, opts)
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		if err := s.Sign(r); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return r
	}

	profile := func() *httpsign.SignConfig {
		return httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(keyID).SetExpiresAfter(3600)
	}

	for _, tt := range []struct {
		name           string
		opts           VerifierOptions
		request        func(t *testing.T) *http.Request
		wantOutcome    Outcome
		err            error
		wantIdentifier bool
		wantStatus     int
	}{
		{
			name:           "signed by Signer",
			opts:           VerifierOptions{Resolver: good},
			request:        func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name: "member key differs from label",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				return sign(t, samesame.SignerOptions{Label: "sig2", AgentKey: "agent2"})
			},
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name: "unsigned",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				return httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			},
			wantOutcome: OutcomeUnverified,
			err:         ErrNoSignature,
		},
		{
			name: "signature with another tag",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
				signCustom(t, r, key, "sig1", httpsign.NewSignConfig().SetTag("other").SetKeyID(keyID), httpsign.NewFields().AddHeader("@authority"))
				return r
			},
			wantOutcome: OutcomeUnverified,
			err:         ErrNoSignature,
		},
		{
			name: "malformed Signature-Input",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Set("Signature-Input", `sig1=("@authority"`)
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
			wantStatus:  http.StatusBadRequest,
		},
		{
			name: "malformed Signature-Agent",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Set(HeaderSignatureAgent, `sig1="unterminated`)
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignatureAgent,
			wantStatus:  http.StatusBadRequest,
		},
		{
			name: "plaintext HTTP",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.TLS = nil
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrInsecureTransport,
		},
		{
			name: "plaintext HTTP allowed",
			opts: VerifierOptions{Resolver: good, AllowInsecure: true},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.TLS = nil
				return r
			},
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name: "TLS terminated by a proxy",
			opts: VerifierOptions{Resolver: good, Scheme: func(r *http.Request) string { return r.Header.Get("X-Forwarded-Proto") }},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.TLS = nil
				r.Header.Set("X-Forwarded-Proto", "https")
				return r
			},
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name: "missing expires",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(keyID),
					httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name: "missing keyid",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetExpiresAfter(60),
					httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name: "authority not covered",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", profile(), httpsign.NewFields().AddHeader("@method").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name: "target-uri instead of authority",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", profile(), httpsign.NewFields().AddHeader("@target-uri").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name:        "expired",
			opts:        VerifierOptions{Resolver: good, Now: func() time.Time { return time.Now().Add(2 * time.Hour) }},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeInvalid,
			err:         ErrExpired,
		},
		{
			name:        "created in the future",
			opts:        VerifierOptions{Resolver: good, Now: func() time.Time { return time.Now().Add(-time.Hour) }},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeInvalid,
			err:         ErrNotYetValid,
		},
		{
			// expires is inside the clock skew, so only the ordering check
			// can catch it.
			name: "expires before created",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1",
					httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(keyID).SetExpires(time.Now().Add(-10*time.Second).Unix()),
					httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:        "validity longer than policy",
			opts:        VerifierOptions{Resolver: good, MaxValidity: 30 * time.Minute},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeInvalid,
			err:         ErrValidityTooLong,
		},
		{
			name: "tampered authority",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Host = "evil.example"
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrBadSignature,
		},
		{
			name: "tampered Signature-Agent",
			opts: VerifierOptions{Resolver: mapResolver{dirs: map[string]*Directory{
				testAgentIdentifier:                    directoryOf(t, key.Public()),
				"https://evil.example" + WellKnownPath: directoryOf(t, key.Public()),
			}}},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Set(HeaderSignatureAgent, `sig1="https://evil.example"`)
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrBadSignature,
		},
		{
			name: "covered member missing from header",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{Label: "sig2", AgentKey: "agent2"})
				// Relabeling the member breaks the covered ;key= lookup;
				// the verifier must not fall back to the signature label.
				r.Header.Set(HeaderSignatureAgent, `sig2="https://signature-agent.test"`)
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			// Protocol draft Section 5.2.1 requires a present Signature-Agent
			// to be covered.
			name: "Signature-Agent not covered",
			opts: VerifierOptions{Resolver: good, StaticKeys: []crypto.PublicKey{key.Public()}},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", profile(), httpsign.NewFields().AddHeader("@authority"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name: "no Signature-Agent and no static key",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
				signCustom(t, r, key, "sig1", profile(), httpsign.NewFields().AddHeader("@authority"))
				return r
			},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name: "Signature-Agent not covered with static key",
			opts: VerifierOptions{StaticKeys: []crypto.PublicKey{key.Public()}},
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
				signCustom(t, r, key, "sig1", profile(), httpsign.NewFields().AddHeader("@authority"))
				return r
			},
			wantOutcome: OutcomeVerified,
		},
		{
			// A custom KeyResolver may build Keys without NewKey.
			name: "hand-built directory key",
			opts: VerifierOptions{Resolver: mapResolver{dirs: map[string]*Directory{
				testAgentIdentifier: {Keys: []Key{{ID: keyID, JWK: directoryOf(t, key.Public()).Keys[0].JWK}}},
			}}},
			request:        func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name:        "key not in directory",
			opts:        VerifierOptions{Resolver: mapResolver{dirs: map[string]*Directory{testAgentIdentifier: directoryOf(t, other.Public())}}},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "discovery failure",
			opts:        VerifierOptions{Resolver: mapResolver{err: errors.New("connection refused")}},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeUnverified,
			err:         ErrDiscovery,
		},
		{
			// Protocol draft Section 6.10: verify with a key held
			// otherwise, but do not attribute to the URL.
			name:        "discovery failure falls back to static key",
			opts:        VerifierOptions{Resolver: mapResolver{err: errors.New("connection refused")}, StaticKeys: []crypto.PublicKey{key.Public()}},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeVerified,
		},
		{
			name:        "no resolver configured",
			opts:        VerifierOptions{},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name: "hmac is refused",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				s, err := httpsign.NewHMACSHA256Signer([]byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"), profile(),
					*httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				if err != nil {
					t.Fatalf("NewHMACSHA256Signer: %v", err)
				}
				in, sig, err := httpsign.SignRequest("sig1", *s, r)
				if err != nil {
					t.Fatalf("SignRequest: %v", err)
				}
				r.Header.Set("Signature-Input", in)
				r.Header.Set("Signature", sig)
				return r
			},
			// test_verify_rejects_shared_hmac
			wantOutcome: OutcomeUnverified,
			err:         ErrUnsupportedAlgorithm,
		},
		{
			// The key's algorithm decides, as in Cloudflare's web-bot-auth
			// crate 0.9.0.
			name: "signature without alg",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				r.Header.Del("Signature-Input")
				r.Header.Del("Signature")
				signCustom(t, r, key, "sig1", profile().SignAlg(false), httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				if strings.Contains(r.Header.Get("Signature-Input"), "alg=") {
					t.Fatalf("signature has alg: %s", r.Header.Get("Signature-Input"))
				}
				return r
			},
			wantOutcome:    OutcomeVerified,
			wantIdentifier: true,
		},
		{
			name:        "nonce required but absent",
			opts:        VerifierOptions{Resolver: good, NonceStore: NewMemoryNonceStore(0), RequireNonce: true},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{DisableNonce: true}) },
			wantOutcome: OutcomeInvalid,
			err:         ErrNonceRequired,
		},
		{
			name:        "nonce store unavailable",
			opts:        VerifierOptions{Resolver: good, NonceStore: failingNonceStore{}},
			request:     func(t *testing.T) *http.Request { return sign(t, samesame.SignerOptions{}) },
			wantOutcome: OutcomeUnverified,
			err:         ErrNonceStore,
		},
		{
			name: "too many signatures",
			opts: VerifierOptions{Resolver: good, MaxSignatures: 1},
			request: func(t *testing.T) *http.Request {
				r := sign(t, samesame.SignerOptions{})
				s, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: testAgentOrigin, Label: "sig2"})
				if err != nil {
					t.Fatalf("NewSigner: %v", err)
				}
				if err := s.Sign(r); err != nil {
					t.Fatalf("Sign: %v", err)
				}
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrTooManySignatures,
		},
		{
			// Both name ed25519, so neither is preferred, and the verifier
			// does not try each until one verifies.
			name: "one bad signature and one good one",
			opts: VerifierOptions{Resolver: good},
			request: func(t *testing.T) *http.Request {
				r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
				r.Header.Set(HeaderSignatureAgent, `sig1="https://signature-agent.test"`)
				signCustom(t, r, other, "bad", profile(), httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				signCustom(t, r, key, "good", profile(), httpsign.NewFields().AddHeader("@authority").AddDictHeader("signature-agent", "sig1"))
				return r
			},
			wantOutcome: OutcomeInvalid,
			err:         ErrAmbiguous,
			wantStatus:  http.StatusForbidden,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			v, err := NewVerifier(tt.opts)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			res, err := v.Verify(tt.request(t))

			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Logf("err: %v", err)
				t.Fatalf("outcome: want %s, got %s", tt.wantOutcome, got)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Logf("want: %v", tt.err)
				t.Logf("got:  %v", err)
				t.Error("got wrong error")
			}
			if tt.wantStatus != 0 && StatusCode(err) != tt.wantStatus {
				t.Errorf("status: want %d, got %d", tt.wantStatus, StatusCode(err))
			}

			if tt.wantOutcome != OutcomeVerified {
				if res != nil {
					t.Errorf("unexpected result %+v", res)
				}
				return
			}

			if res.KeyID != keyID {
				t.Errorf("keyid: want %s, got %s", keyID, res.KeyID)
			}
			switch {
			case tt.wantIdentifier && (res.Identifier == nil || res.Identifier.String() != testAgentIdentifier):
				t.Errorf("identifier: want %s, got %v", testAgentIdentifier, res.Identifier)
			case !tt.wantIdentifier && res.Identifier != nil:
				t.Errorf("identifier: want none, got %s", res.Identifier)
			}
		})
	}
}

// stdSignatureInput and stdSignature are StandardTestVector of Cloudflare's
// web-bot-auth crate 0.9.0 (src/message_signatures.rs). The RFC 9421 Ed25519
// test key signs @authority example.com, and the signature expires at
// 1735693200.
const (
	stdSignatureInput = `sig1=("@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=1735693200;nonce="gubxywVx7hzbYKatLgzuKDllDAIXAkz41PydU7aOY7vT+Mb3GJNxW0qD4zJ+IOQ1NVtg+BNbTCRUMt1Ojr5BgA==";tag="web-bot-auth"`
	stdSignature      = `sig1=:uz2SAv+VIemw+Oo890bhYh6Xf5qZdLUgv6/PbiQfCFXcX/vt1A8Pf7OcgL2yUDUYXFtffNpkEr5W6dldqFrkDg==:`
)

func TestVerifyRepeats(t *testing.T) {
	t.Parallel()

	pub, _ := loadEd25519(t)
	v, err := NewVerifier(VerifierOptions{
		StaticKeys:    []crypto.PublicKey{pub},
		AllowTestKeys: true,
		Now:           func() time.Time { return time.Unix(1735689660, 0) },
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	const (
		in  = stdSignatureInput
		sig = stdSignature
	)
	for _, tt := range []struct {
		name             string
		input, signature []string
		wantOutcome      Outcome
		err              error
	}{
		{
			name:        "one signature",
			input:       []string{in},
			signature:   []string{sig},
			wantOutcome: OutcomeVerified,
		},
		// test_parsing_rejects_duplicate_labels
		{
			name:        "label repeated in Signature-Input on one line",
			input:       []string{in + ", " + in},
			signature:   []string{sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			name:        "label repeated in Signature-Input on two lines",
			input:       []string{in, in},
			signature:   []string{sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			name:        "label repeated in Signature on one line",
			input:       []string{in},
			signature:   []string{sig + ", " + sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			name:        "label repeated in Signature on two lines",
			input:       []string{in},
			signature:   []string{sig, sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			name:        "malformed second Signature-Input line",
			input:       []string{in, "!!!invalid!!!"},
			signature:   []string{sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			name:        "malformed second Signature line",
			input:       []string{in},
			signature:   []string{sig, "!!!invalid!!!"},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			// A count that splits at every comma would see sig1 twice.
			name:        "comma inside a quoted parameter of another signature",
			input:       []string{in + `, other=("@authority");created=1735689600;tag="x\", sig1=y"`},
			signature:   []string{sig + ", other=:AA==:"},
			wantOutcome: OutcomeVerified,
		},
		// test_parsing_rejects_duplicate_components
		{
			name:        "component covered twice",
			input:       []string{strings.Replace(in, `("@authority")`, `("@authority" "@authority")`, 1)},
			signature:   []string{sig},
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignature,
		},
		{
			// sig2 names an algorithm that is not accepted, so sig1 is
			// the signature verified, and sig2 is never checked.
			name:        "component covered twice by another signature",
			input:       []string{in + `, sig2=("@authority" "@authority");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="rsa-pss-sha512";expires=1735693200;tag="web-bot-auth"`},
			signature:   []string{sig + ", sig2=:AA==:"},
			wantOutcome: OutcomeVerified,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			for _, line := range tt.input {
				r.Header.Add("Signature-Input", line)
			}
			for _, line := range tt.signature {
				r.Header.Add("Signature", line)
			}

			_, err := v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
		})
	}
}

func TestParseSignatureDictionary(t *testing.T) {
	t.Parallel()

	const (
		a = `sig1=("@authority");created=1735689600`
		b = `sig2=("@authority");created=1735689600`
	)
	for _, tt := range []struct {
		name    string
		lines   []string
		members int
		err     bool
	}{
		// parse_signature_dictionary_fails_closed_on_malformed_or_duplicate_lines
		{name: "two lines", lines: []string{a, b}, members: 2},
		{name: "malformed second line", lines: []string{a, "!!!invalid!!!"}, err: true},
		{name: "label repeated on two lines", lines: []string{a, a}, err: true},

		{name: "no lines", members: 0},
		{name: "label repeated on one line", lines: []string{a + ", " + a}, err: true},
		{name: "Boolean member repeated", lines: []string{"sig1, sig1;x"}, err: true},
		{name: "comma in a quoted parameter", lines: []string{`sig1=("@authority");nonce="a, sig1=b"`}, members: 1},
		{name: "escaped quote before a comma", lines: []string{`sig1=("@authority");nonce="a\", sig1=b"`}, members: 1},
		{name: "escaped backslash before the closing quote", lines: []string{`sig1=("@authority");nonce="a\\", sig2=:AA==:`}, members: 2},
		{name: "comma in a component parameter", lines: []string{`sig1=("signature-agent";key="a, sig1=b" "@authority"), sig2=:AA==:`}, members: 2},
		{name: "comma in a display string", lines: []string{`sig1=("@authority");x=%"a, sig1=b"`}, members: 1},
		{name: "label repeated after a display string that ends in a backslash", lines: []string{`sig1=("@authority");x=%"a\", sig1=("@authority")`}, err: true},
		{name: "display string that ends in a backslash before a quoted comma", lines: []string{`x=%"a\", y="b, c, d"`}, members: 2},
		{name: "byte sequences", lines: []string{"sig1=:AA==:, sig2=:AA==:"}, members: 2},
		{name: "label repeated after a quoted comma", lines: []string{`sig1=("@authority");nonce="a, b", sig1=:AA==:`}, err: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			d, err := parseSignatureDictionary("Signature-Input", tt.lines)
			if tt.err {
				if !errors.Is(err, ErrMalformedSignature) {
					t.Errorf("want %v, got %v", ErrMalformedSignature, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseSignatureDictionary: %v", err)
			}
			if got := len(d.Names()); got != tt.members {
				t.Errorf("members: want %d, got %d", tt.members, got)
			}
		})
	}
}

// Component identity follows Cloudflare's web-bot-auth crate 0.9.0
// (src/components.rs).
func TestCoveredComponentsIdentity(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		components string
		err        error
	}{
		{`"@authority" "@authority"`, ErrMalformedSignature},
		{`"@authority" "Content-Type" "content-type"`, ErrMalformedSignature},
		{`"@authority";req=?0 "@authority"`, ErrMalformedSignature},
		{`"@authority" "content-type";sf=?0 "content-type"`, ErrMalformedSignature},
		{`"@authority" "signature-agent" "signature-agent"`, ErrMalformedSignature},
		{`"@authority" "signature-agent";key="a" "signature-agent";key="a"`, ErrMalformedSignature},
		{`"@authority" "@authority";req`, nil},
		{`"@authority" "x";key="a" "x";key="b"`, nil},
		{`"@authority" "x";req;tr "x";tr;req`, nil},
		{`"@authority" "@query-param";name="a" "@query-param";name="b"`, nil},
		// Two covered Signature-Agent members are told apart by the label,
		// in signedMember.
		{`"@authority" "signature-agent";key="a" "signature-agent";key="b"`, nil},
	} {
		t.Run(tt.components, func(t *testing.T) {
			t.Parallel()

			sigInputs, err := httpsfv.UnmarshalDictionary([]string{"sig1=(" + tt.components + ")"})
			if err != nil {
				t.Fatalf("UnmarshalDictionary: %v", err)
			}
			_, err = coveredComponents(sigInputs, "sig1")
			switch {
			case tt.err == nil && err != nil:
				t.Errorf("want no error, got %v", err)
			case tt.err != nil && !errors.Is(err, tt.err):
				t.Errorf("want %v, got %v", tt.err, err)
			}
		})
	}
}

// A signature over @request-target verifies only for the URL that was signed,
// and not for one whose path decodes to the same characters.
func TestVerifyRequestTarget(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	v, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{key.Public()}, AllowInsecure: true})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	for _, tt := range []struct {
		name         string
		signed, sent string
		wantOutcome  Outcome
		err          error
	}{
		{name: "path as signed", signed: "/files/a/b", sent: "/files/a/b", wantOutcome: OutcomeVerified},
		{name: "path and query as signed", signed: "/a?b=1", sent: "/a?b=1", wantOutcome: OutcomeVerified},
		{name: "slash sent encoded", signed: "/files/a/b", sent: "/files/a%2Fb", wantOutcome: OutcomeInvalid, err: ErrBadSignature},
		{name: "question mark sent encoded", signed: "/a?b=1", sent: "/a%3Fb=1", wantOutcome: OutcomeInvalid, err: ErrBadSignature},
		{name: "empty query added", signed: "/a", sent: "/a?", wantOutcome: OutcomeInvalid, err: ErrBadSignature},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			signed := httptest.NewRequest(http.MethodGet, tt.signed, nil)
			signCustom(t, signed, key, "sig1",
				httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(mustThumbprint(t, key.Public())).SetExpiresAfter(60),
				httpsign.NewFields().AddHeaders("@authority", "@request-target"))
			sent := httptest.NewRequest(http.MethodGet, tt.sent, nil)
			sent.Header = signed.Header

			_, err := v.Verify(sent)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
		})
	}
}

// The values of covered components follow RFC 9421 Section 2. The signature
// base is written by hand, because httpsign would sign the same values it
// verifies.
func TestVerifyComponentValues(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	v, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{key.Public()}, AllowInsecure: true})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	for _, tt := range []struct {
		name        string
		host        string // example.com when empty
		https       bool
		target      string   // / when empty
		header      []string // the lines of the X-A header
		authority   string   // the signed @authority, example.com when empty
		component   string   // the component covered beside @authority, "@request-target" when empty
		signed      string   // the signed value of component, target when empty
		wantOutcome Outcome
	}{
		{name: "encoded slash signed as sent", target: "/files/a%2Fb", wantOutcome: OutcomeVerified},
		{name: "encoded space signed as sent", target: "/a%20b", wantOutcome: OutcomeVerified},
		{name: "encoded space signed decoded", target: "/a%20b", signed: "/a b", wantOutcome: OutcomeInvalid},
		{name: "empty query signed as sent", target: "/a?", wantOutcome: OutcomeVerified},
		// RFC 9421 Section 2.5 allows only ASCII in a component value.
		{name: "raw non-ASCII character signed as sent", target: "/é", wantOutcome: OutcomeInvalid},
		{name: "raw number sign signed as sent", target: "/a#b", wantOutcome: OutcomeVerified},
		// The path sent decodes to the same characters as the one signed.
		{name: "@request-target sent with a raw number sign", target: "/a#b%2Fc", signed: "/a%23b/c", wantOutcome: OutcomeInvalid},
		{name: "@path sent with a raw number sign", target: "/a#b%2Fc", component: `"@path"`, signed: "/a%23b/c", wantOutcome: OutcomeInvalid},
		{name: "@target-uri sent with a raw number sign", target: "/a#b%2Fc", component: `"@target-uri"`, signed: "http://example.com/a%23b/c", wantOutcome: OutcomeInvalid},
		{name: "@target-uri with a parameter sent with a raw number sign", target: "/a#b%2Fc", component: `"@target-uri";tr`, signed: "http://example.com/a%23b/c", wantOutcome: OutcomeInvalid},
		{name: "@target-uri absolute form sent with a raw number sign", target: "http://example.com/a#b%2Fc", component: `"@target-uri"`, signed: "http://example.com/a%23b/c", wantOutcome: OutcomeInvalid},
		{name: "raw brace in @target-uri signed encoded", target: "/a{b", component: `"@target-uri"`, signed: "http://example.com/a%7Bb", wantOutcome: OutcomeInvalid},
		{name: "raw non-ASCII character in @target-uri signed encoded", target: "/é", component: `"@target-uri"`, signed: "http://example.com/%C3%A9", wantOutcome: OutcomeInvalid},
		{name: "@target-uri signed as sent", target: "/a%23b/c?d=%2F", component: `"@target-uri"`, signed: "http://example.com/a%23b/c?d=%2F", wantOutcome: OutcomeVerified},
		{name: "@target-uri with an encoded slash signed as sent", target: "/a%23b%2Fc", component: `"@target-uri"`, signed: "http://example.com/a%23b%2Fc", wantOutcome: OutcomeVerified},
		{name: "absolute form signed as sent", target: "http://example.com/a", wantOutcome: OutcomeVerified},
		{name: "absolute form signed as a path", target: "http://example.com/a", signed: "/a", wantOutcome: OutcomeInvalid},

		{name: "raw brace in @path signed as sent", target: "/a{b", component: `"@path"`, wantOutcome: OutcomeVerified},
		{name: "raw brace in @path signed encoded", target: "/a{b", component: `"@path"`, signed: "/a%7Bb", wantOutcome: OutcomeInvalid},
		{name: "raw pipe in @path signed encoded", target: "/a|b", component: `"@path"`, signed: "/a%7Cb", wantOutcome: OutcomeInvalid},
		{name: "raw non-ASCII character in @path signed encoded", target: "/é", component: `"@path"`, signed: "/%C3%A9", wantOutcome: OutcomeInvalid},

		{name: "raw non-ASCII query in @query", target: "/?a=é", component: `"@query"`, signed: "?a=é", wantOutcome: OutcomeInvalid},
		{name: "raw non-ASCII query in @target-uri", target: "/?a=é", component: `"@target-uri"`, signed: "http://example.com/?a=é", wantOutcome: OutcomeInvalid},
		{name: "raw non-ASCII query in @request-target", target: "/?a=é", wantOutcome: OutcomeInvalid},
		{name: "raw non-ASCII query not covered", target: "/?a=é", component: `"@method"`, signed: "GET", wantOutcome: OutcomeVerified},
		{name: "semicolon in the query", target: "/?a;b", component: `"@query"`, signed: "?a;b", wantOutcome: OutcomeVerified},
		{name: "semicolon in a query not covered", target: "/?a;b", component: `"@method"`, signed: "GET", wantOutcome: OutcomeVerified},
		{name: "invalid percent-encoding in the query", target: "/?a=%zz", component: `"@query"`, signed: "?a=%zz", wantOutcome: OutcomeVerified},
		{name: "invalid percent-encoding in a query not covered", target: "/?a=%zz", component: `"@method"`, signed: "GET", wantOutcome: OutcomeVerified},

		{name: "@query-param asterisk signed as is", target: "/?a=x*y", component: `"@query-param";name="a"`, signed: "x*y", wantOutcome: OutcomeVerified},
		{name: "@query-param asterisk signed encoded", target: "/?a=x*y", component: `"@query-param";name="a"`, signed: "x%2Ay", wantOutcome: OutcomeInvalid},
		{name: "@query-param tilde signed encoded", target: "/?a=x~y", component: `"@query-param";name="a"`, signed: "x%7Ey", wantOutcome: OutcomeVerified},
		{name: "@query-param tilde signed as is", target: "/?a=x~y", component: `"@query-param";name="a"`, signed: "x~y", wantOutcome: OutcomeInvalid},
		{name: "@query-param invalid UTF-8 signed as U+FFFD", target: "/?a=%FF", component: `"@query-param";name="a"`, signed: "%EF%BF%BD", wantOutcome: OutcomeVerified},
		{name: "@query-param invalid UTF-8 signed as sent", target: "/?a=%FF", component: `"@query-param";name="a"`, signed: "%FF", wantOutcome: OutcomeInvalid},
		// httpsign v0.6.1 wrote one line into the signature base for each value.
		{name: "@query-param name sent twice", target: "/?a=1&a=2", component: `"@query-param";name="a"`, signed: "1\n\"@query-param\";name=\"a\": 2", wantOutcome: OutcomeInvalid},

		{name: "non-ASCII header value", header: []string{"é"}, component: `"x-a"`, signed: "é", wantOutcome: OutcomeInvalid},
		{name: "header covered with sf", header: []string{"a=1,  b=2"}, component: `"x-a";sf`, signed: "a=1, b=2", wantOutcome: OutcomeInvalid},
		{name: "String split over two header lines", header: []string{`b="x`, `y"`}, component: `"x-a";key="b"`, signed: `"x,y"`, wantOutcome: OutcomeInvalid},

		{name: "uppercase host signed as sent", host: "EXAMPLE.com", authority: "EXAMPLE.com", wantOutcome: OutcomeInvalid},
		{name: "uppercase host signed in lowercase", host: "EXAMPLE.com", wantOutcome: OutcomeVerified},
		{name: "port 80 over http signed as sent", host: "example.com:80", authority: "example.com:80", wantOutcome: OutcomeInvalid},
		{name: "port 80 over http left out", host: "example.com:80", wantOutcome: OutcomeVerified},
		{name: "port 443 over https signed as sent", host: "example.com:443", https: true, authority: "example.com:443", wantOutcome: OutcomeInvalid},
		{name: "port 443 over https left out", host: "example.com:443", https: true, wantOutcome: OutcomeVerified},
		{name: "empty port signed as sent", host: "example.com:", authority: "example.com:", wantOutcome: OutcomeInvalid},
		{name: "empty port left out", host: "example.com:", wantOutcome: OutcomeVerified},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			r := httptest.NewRequest(http.MethodGet, cmp.Or(tt.target, "/"), nil)
			r.Host = cmp.Or(tt.host, "example.com")
			if tt.https {
				r.TLS = &tls.ConnectionState{}
			}
			for _, line := range tt.header {
				r.Header.Add("X-A", line)
			}
			now := time.Now().Unix()
			component := cmp.Or(tt.component, `"@request-target"`)
			params := fmt.Sprintf(`("@authority" %s);created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`, component, now, now+60, mustThumbprint(t, key.Public()))
			base := fmt.Sprintf("\"@authority\": %s\n%s: %s\n\"@signature-params\": %s",
				cmp.Or(tt.authority, "example.com"), component, cmp.Or(tt.signed, tt.target, "/"), params)
			sig, err := key.Sign(nil, []byte(base), crypto.Hash(0))
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			r.Header.Set("Signature-Input", "sig1="+params)
			r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(sig)+":")

			_, err = v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.wantOutcome == OutcomeInvalid && !errors.Is(err, ErrBadSignature) {
				t.Errorf("error: want %v, got %v", ErrBadSignature, err)
			}
		})
	}
}

func TestVerifyReplay(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	s, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: testAgentOrigin})
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	v, err := NewVerifier(VerifierOptions{
		Resolver:   mapResolver{dirs: map[string]*Directory{testAgentIdentifier: directoryOf(t, key.Public())}},
		NonceStore: NewMemoryNonceStore(0),
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	if err := s.Sign(r); err != nil {
		t.Fatalf("Sign: %v", err)
	}

	if _, err := v.Verify(r); err != nil {
		t.Fatalf("first Verify: %v", err)
	}

	_, err = v.Verify(r)
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("second Verify: want %v, got %v", ErrReplay, err)
	}
	if StatusCode(err) != http.StatusTooManyRequests {
		t.Errorf("status: want 429, got %d", StatusCode(err))
	}
}

func TestNewVerifierRejectsTestKeys(t *testing.T) {
	t.Parallel()

	pub, _ := loadEd25519(t)

	if _, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{pub}}); !errors.Is(err, ErrTestKey) {
		t.Errorf("want %v, got %v", ErrTestKey, err)
	}
	if _, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{pub}, AllowTestKeys: true}); err != nil {
		t.Errorf("AllowTestKeys: %v", err)
	}
	mldsaPub, err := jwk.Export[any](vectorPublicKey(t, mldsa44Vectors(t)[0].Key))
	if err != nil {
		t.Fatalf("jwk.Export: %v", err)
	}
	if _, err := NewVerifier(VerifierOptions{StaticKeys: []crypto.PublicKey{mldsaPub}}); !errors.Is(err, ErrTestKey) {
		t.Errorf("ML-DSA-44: want %v, got %v", ErrTestKey, err)
	}
	if _, err := NewVerifier(VerifierOptions{RequireNonce: true}); err == nil {
		t.Error("RequireNonce without NonceStore was accepted")
	}
}

func mustThumbprint(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()

	k, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		t.Fatalf("jwk.Import: %v", err)
	}
	id, err := Thumbprint(k)
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	return id
}

func FuzzVerify(f *testing.F) {
	f.Add(`agent2="https://signature-agent.test"`,
		`sig2=("@authority" "signature-agent";key="agent2");created=1735689600;keyid="poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U";alg="ed25519";expires=4889289600;tag="web-bot-auth"`,
		`sig2=:RdNFx5Bj6au3YgAMQL/RzmUlZE8QZLIaXGRpw985hWnwPfMxT228NMk6ehRS1PSl4e8PhbNZACSanGdhEwYCCg==:`)
	f.Add(`"https://signature-agent.test"`, `sig2=("signature-agent");tag="web-bot-auth"`, `sig2=:AA==:`)
	f.Add(``, `a=();tag="web-bot-auth";keyid="x";created=1;expires=2`, `a=:AA==:`)

	pub, _ := ed25519Public()
	v, err := NewVerifier(VerifierOptions{
		Resolver:      mapResolver{dirs: map[string]*Directory{testAgentIdentifier: {Keys: []Key{pub}}}},
		MaxValidity:   200 * 365 * 24 * time.Hour,
		Now:           func() time.Time { return time.Unix(1735690000, 0) },
		AllowTestKeys: true,
	})
	if err != nil {
		f.Fatalf("NewVerifier: %v", err)
	}

	f.Fuzz(func(t *testing.T, agent, input, sig string) {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		r.Header.Set(HeaderSignatureAgent, agent)
		r.Header.Set("Signature-Input", input)
		r.Header.Set("Signature", sig)

		res, err := v.Verify(r)
		if (res == nil) == (err == nil) {
			t.Fatalf("want exactly one of result and error, got %+v, %v", res, err)
		}
	})
}

// ed25519Public returns the RFC 9421 B.1.4 key as a directory Key without a
// *testing.T, for fuzz setup.
func ed25519Public() (Key, error) {
	k, err := jwk.ParseKey([]byte(testEd25519JWK))
	if err != nil {
		return Key{}, err
	}
	return NewKey(k)
}

// One agent flooding the nonce store must not make another agent's requests
// unverifiable or replayable, and nonces are only compared within an agent.
func TestVerifyNonceScopes(t *testing.T) {
	t.Parallel()

	honestKey, flooderKey := mustGenerate(t, "ed25519"), mustGenerate(t, "ed25519")
	const flooderOrigin = "https://flooder.test"
	store := NewMemoryNonceStore(16)

	v, err := NewVerifier(VerifierOptions{
		Resolver: mapResolver{dirs: map[string]*Directory{
			testAgentIdentifier:           directoryOf(t, honestKey.Public()),
			flooderOrigin + WellKnownPath: directoryOf(t, flooderKey.Public()),
		}},
		NonceStore: store,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	signed := func(t *testing.T, key crypto.Signer, origin string) *http.Request {
		t.Helper()
		s, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: origin})
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		if err := s.Sign(r); err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return r
	}

	honest := signed(t, honestKey, testAgentOrigin)
	res, err := v.Verify(honest)
	if err != nil {
		t.Fatalf("honest Verify: %v", err)
	}
	if !res.NonceChecked {
		t.Error("NonceChecked is false after a nonce store check")
	}

	for range 100 {
		if _, err := v.Verify(signed(t, flooderKey, flooderOrigin)); err != nil {
			t.Fatalf("flooder Verify: %v", err)
		}
	}

	if _, err := v.Verify(signed(t, honestKey, testAgentOrigin)); err != nil {
		t.Errorf("honest agent unverifiable after a flood: %v", err)
	}
	if _, err := v.Verify(honest); !errors.Is(err, ErrReplay) {
		t.Errorf("honest replay after a flood: want %v, got %v", ErrReplay, err)
	}

	// The same nonce under another agent is not a replay.
	scoped := NewMemoryNonceStore(0)
	for _, scope := range []string{testAgentIdentifier, flooderOrigin + WellKnownPath} {
		fresh, err := scoped.CheckAndRecord(context.Background(), scope, "same-nonce", time.Now().Add(time.Hour))
		if err != nil || !fresh {
			t.Errorf("%s: want fresh, got %v, %v", scope, fresh, err)
		}
	}
}
