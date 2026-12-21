// Copied from github.com/TecharoHQ/samesame v1.0.0 (e2e_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"cmp"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/samesame"
	"github.com/yaronf/httpsign"
)

// TestEndToEnd runs the whole protocol over TLS: an agent signs with
// Signer.Transport, the origin verifies with Verifier, and the verifier
// discovers the agent's key through Fetcher from a DirectoryHandler.
func TestEndToEnd(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	rotatedOut := mustGenerate(t, "ed25519")

	// The agent's key directory.
	dirSrv := newTestDirectoryServer(t, mustDirectoryHandler(t, key))
	agentOrigin := dirSrv.srv.URL
	agentID := agentOrigin + WellKnownPath

	// The origin, which reports what the verifier decided.
	pool := x509.NewCertPool()
	pool.AddCert(dirSrv.srv.Certificate())
	verifier, err := NewVerifier(VerifierOptions{
		Resolver: NewFetcher(FetcherOptions{
			TLSConfig:                 &tls.Config{RootCAs: pool},
			AllowPrivateAddresses:     true,
			VerifyDirectorySignatures: true,
		}),
		NonceStore: NewMemoryNonceStore(0),
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := verifier.Verify(r)
		if err != nil {
			if OutcomeOf(err) == OutcomeUnverified {
				_ = WriteChallenge(w, ChallengeOptions{})
			}
			http.Error(w, err.Error(), StatusCode(err))
			return
		}
		_, _ = io.WriteString(w, res.Identifier.String()+" "+res.KeyID)
	}))
	t.Cleanup(origin.Close)

	get := func(t *testing.T, signer crypto.Signer) (int, string, http.Header) {
		t.Helper()

		transport := origin.Client().Transport
		if signer != nil {
			s, err := samesame.NewSigner(signer, samesame.SignerOptions{AgentOrigin: agentOrigin})
			if err != nil {
				t.Fatalf("NewSigner: %v", err)
			}
			transport = s.Transport(transport)
		}

		resp, err := (&http.Client{Transport: transport}).Get(origin.URL + "/page")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, strings.TrimSpace(string(body)), resp.Header
	}

	t.Run("verified", func(t *testing.T) {
		code, body, _ := get(t, key)
		if code != http.StatusOK {
			t.Fatalf("want 200, got %d: %s", code, body)
		}
		if want := agentID + " " + mustThumbprint(t, key.Public()); body != want {
			t.Errorf("want %q, got %q", want, body)
		}
	})

	t.Run("unsigned gets a challenge", func(t *testing.T) {
		code, body, hdr := get(t, nil)
		if code != http.StatusForbidden {
			t.Fatalf("want 403, got %d: %s", code, body)
		}
		if hdr.Get("Accept-Signature") == "" {
			t.Error("no Accept-Signature challenge")
		}
	})

	t.Run("key not in the directory", func(t *testing.T) {
		code, body, _ := get(t, rotatedOut)
		if code != http.StatusForbidden || !strings.Contains(body, "unverified") {
			t.Fatalf("want 403 unverified, got %d: %s", code, body)
		}
	})

	t.Run("replayed request", func(t *testing.T) {
		s, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: agentOrigin})
		if err != nil {
			t.Fatalf("NewSigner: %v", err)
		}
		req, err := http.NewRequest(http.MethodGet, origin.URL+"/page", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Sign(req); err != nil {
			t.Fatalf("Sign: %v", err)
		}

		codes := make([]int, 2)
		for i := range codes {
			resp, err := origin.Client().Do(req.Clone(req.Context()))
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			_ = resp.Body.Close()
			codes[i] = resp.StatusCode
		}
		if codes[0] != http.StatusOK || codes[1] != http.StatusTooManyRequests {
			t.Errorf("want 200 then 429, got %v", codes)
		}
	})
}

// jwkSetHandler serves the public half of key as a JWK Set with the media
// type contentType. The key's kid is an operator's label, not its thumbprint,
// which protocol draft -01 Section 5.5 allows away from the well-known path.
func jwkSetHandler(t *testing.T, key crypto.Signer, contentType string) http.Handler {
	t.Helper()

	body := `{"keys":[` + strings.Replace(jwkJSON(t, key.Public()), "{", `{"kid":"operator-label",`, 1) + `]}`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, body)
	})
}

// TestEndToEndSignatureAgentForms verifies requests that name their key
// directory in each form of protocol draft -01 Section 5.2.1, against a key
// server over TLS, and checks which URLs the verifier fetched.
func TestEndToEndSignatureAgentForms(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	keyID := mustThumbprint(t, key.Public())
	directory := mustDirectoryHandler(t, key)
	jwks := jwkSetHandler(t, key, "application/jwk-set+json")
	const wellKnown = WellKnownPath

	for _, tt := range []struct {
		name   string
		routes map[string]http.Handler // by path, and any other path answers 404
		agent  []string                // Signature-Agent field lines, {host} being the key server's
		label  string                  // sig1 when empty
		// keys are the covered signature-agent components besides
		// "@authority", each by its key, and "" for the bare component. With
		// unsigned set, every one is a keyed component, "" giving key="", and
		// the request carries them with a signature that never verifies,
		// because httpsign cannot sign them.
		keys         []string
		unsigned     bool
		wantOutcome  Outcome
		err          error
		wantID       string   // with {host}
		wantRequests []string // the key server's request URIs, in order
	}{
		{
			name:         "well-known URL as a dictionary member",
			routes:       map[string]http.Handler{wellKnown: directory},
			agent:        []string{`sig="https://{host}` + wellKnown + `"`},
			label:        "sig",
			keys:         []string{"sig"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}" + wellKnown,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "JWK Set URL with operator kids",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`sig1="https://{host}/jwks.json"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json"},
		},
		{
			name:         "query is fetched and left out of the identifier",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`sig1="https://{host}/jwks.json?v=2"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json?v=2"},
		},
		{
			name:         "origin falls back to itself on 404",
			routes:       map[string]http.Handler{"/": jwks},
			agent:        []string{`sig1="https://{host}"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}",
			wantRequests: []string{wellKnown, "/"},
		},
		{
			name:         "origin falls back to itself on 410",
			routes:       map[string]http.Handler{wellKnown: status(http.StatusGone), "/": jwks},
			agent:        []string{`sig1="https://{host}/?v=2"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/",
			wantRequests: []string{wellKnown, "/?v=2"},
		},
		{
			name:         "origin does not fall back on 500",
			routes:       map[string]http.Handler{wellKnown: status(http.StatusInternalServerError), "/": jwks},
			agent:        []string{`sig1="https://{host}"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeUnverified,
			err:          ErrDiscovery,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "origin prefers its well-known directory",
			routes:       map[string]http.Handler{wellKnown: directory, "/": jwks},
			agent:        []string{`sig1="https://{host}"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}" + wellKnown,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "legacy origin",
			routes:       map[string]http.Handler{wellKnown: directory},
			agent:        []string{`"https://{host}"`},
			keys:         []string{""},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}" + wellKnown,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "legacy origin does not fall back",
			routes:       map[string]http.Handler{"/": jwks},
			agent:        []string{`"https://{host}"`},
			keys:         []string{""},
			wantOutcome:  OutcomeUnverified,
			err:          ErrDiscovery,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "legacy JWK Set URL",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`"https://{host}/jwks.json"`},
			keys:         []string{""},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json"},
		},
		{
			name:         "well-known path needs the directory media type",
			routes:       map[string]http.Handler{wellKnown: jwks},
			agent:        []string{`sig1="https://{host}` + wellKnown + `"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeUnverified,
			err:          ErrDiscovery,
			wantRequests: []string{wellKnown},
		},
		{
			name:         "well-known path drops a key whose kid is not its thumbprint",
			routes:       map[string]http.Handler{wellKnown: jwkSetHandler(t, key, MediaTypeDirectory)},
			agent:        []string{`sig1="https://{host}"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeUnverified,
			err:          ErrKeyUnknown,
			wantRequests: []string{wellKnown},
		},
		{
			name:        "member with a parameter is skipped",
			routes:      map[string]http.Handler{"/jwks.json": jwks},
			agent:       []string{`sig1="https://{host}/jwks.json";type=jwks_uri`},
			keys:        []string{"sig1"},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "member replaced by a later line with a parameter is skipped",
			routes:      map[string]http.Handler{"/jwks.json": jwks},
			agent:       []string{`sig1="https://{host}/jwks.json"`, `sig1="https://{host}/jwks.json";x`},
			keys:        []string{"sig1"},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:         "member replaced by a later line",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`sig1="https://{host}/old.json"`, `sig1="https://{host}/jwks.json"`},
			keys:         []string{"sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json"},
		},
		{
			name:        "userinfo is not fetched",
			routes:      map[string]http.Handler{"/jwks.json": jwks},
			agent:       []string{`sig1="https://user@{host}/jwks.json"`},
			keys:        []string{"sig1"},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "fragment is not fetched",
			routes:      map[string]http.Handler{"/jwks.json": jwks},
			agent:       []string{`sig1="https://{host}/jwks.json#k"`},
			keys:        []string{"sig1"},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "legacy value covered with a key",
			routes:      map[string]http.Handler{wellKnown: directory},
			agent:       []string{`"https://{host}"`},
			keys:        []string{"sig1"},
			unsigned:    true,
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "legacy value covered with an empty key",
			routes:      map[string]http.Handler{wellKnown: directory},
			agent:       []string{`"https://{host}"`},
			keys:        []string{""},
			unsigned:    true,
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "dictionary member covered with an empty key",
			routes:      map[string]http.Handler{wellKnown: directory},
			agent:       []string{`sig1="https://{host}"`},
			keys:        []string{""},
			unsigned:    true,
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:         "two members covered, the label's applies",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`other="https://{host}/other.json", sig1="https://{host}/jwks.json"`},
			keys:         []string{"other", "sig1"},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json"},
		},
		{
			name:        "two members covered, neither the label's",
			agent:       []string{`a="https://{host}/jwks.json", b="https://{host}/jwks.json"`},
			keys:        []string{"a", "b"},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:         "one member covered without a key",
			routes:       map[string]http.Handler{"/jwks.json": jwks},
			agent:        []string{`sig1="https://{host}/jwks.json"`},
			keys:         []string{""},
			wantOutcome:  OutcomeVerified,
			wantID:       "https://{host}/jwks.json",
			wantRequests: []string{"/jwks.json"},
		},
		{
			// Cloudflare's web-bot-auth crate 0.9.0 returns both members to
			// its caller. Aegis does not pick one.
			name:        "two members covered without a key",
			agent:       []string{`a="https://{host}/jwks.json", b="https://{host}/jwks.json"`},
			keys:        []string{""},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			// test_signature_agents_are_parsed_with_fallback gets two links
			// from the crate. Aegis does not pick one.
			name:        "two legacy lines covered",
			agent:       []string{`"https://{host}"`, `"https://{host}"`},
			keys:        []string{""},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:        "covered member missing from the header",
			agent:       []string{`other="https://{host}/jwks.json"`},
			keys:        []string{"sig1"},
			unsigned:    true,
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:        "every member covered without a key is skipped",
			agent:       []string{`sig1="https://{host}/jwks.json";x`},
			keys:        []string{""},
			wantOutcome: OutcomeUnverified,
			err:         ErrKeyUnknown,
		},
		{
			name:        "Signature-Agent not covered",
			agent:       []string{`sig1="https://{host}/jwks.json"`},
			wantOutcome: OutcomeInvalid,
			err:         ErrProfile,
		},
		{
			name:        "empty Signature-Agent",
			agent:       []string{``},
			keys:        []string{"sig1"},
			unsigned:    true,
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignatureAgent,
		},
		{
			name:        "member that is not https fails the header",
			agent:       []string{`sig1="http://{host}/jwks.json"`},
			keys:        []string{"sig1"},
			unsigned:    true,
			wantOutcome: OutcomeInvalid,
			err:         ErrMalformedSignatureAgent,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if h, ok := tt.routes[r.URL.Path]; ok {
					h.ServeHTTP(w, r)
					return
				}
				http.NotFound(w, r)
			}))
			host := strings.TrimPrefix(srv.srv.URL, "https://")
			v, err := NewVerifier(VerifierOptions{Resolver: fetcherFor(t, srv, FetcherOptions{}, nil)})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}

			label := cmp.Or(tt.label, "sig1")
			r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			for _, line := range tt.agent {
				r.Header.Add(HeaderSignatureAgent, strings.ReplaceAll(line, "{host}", host))
			}
			if tt.unsigned {
				components := []string{`"@authority"`}
				for _, k := range tt.keys {
					components = append(components, fmt.Sprintf(`"signature-agent";key=%q`, k))
				}
				now := time.Now().Unix()
				r.Header.Set("Signature-Input", fmt.Sprintf(`%s=(%s);created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`,
					label, strings.Join(components, " "), now, now+60, keyID))
				r.Header.Set("Signature", label+"=:AA==:")
			} else {
				fields := httpsign.NewFields().AddHeader("@authority")
				for _, k := range tt.keys {
					if k == "" {
						fields.AddHeader("signature-agent")
					} else {
						fields.AddDictHeader("signature-agent", k)
					}
				}
				signCustom(t, r, key, label, httpsign.NewSignConfig().SetTag(TagWebBotAuth).SetKeyID(keyID).SetExpiresAfter(60), fields)
			}

			res, err := v.Verify(r)
			if got := OutcomeOf(err); got != tt.wantOutcome {
				t.Fatalf("outcome: want %s, got %s (%v)", tt.wantOutcome, got, err)
			}
			if tt.err != nil && !errors.Is(err, tt.err) {
				t.Errorf("error: want %v, got %v", tt.err, err)
			}
			if want := strings.ReplaceAll(tt.wantID, "{host}", host); res != nil && res.Identifier.String() != want {
				t.Errorf("identifier: want %s, got %s", want, res.Identifier)
			}

			srv.mu.Lock()
			var requests []string
			for _, req := range srv.lastReqs {
				requests = append(requests, req.URL.RequestURI())
			}
			srv.mu.Unlock()
			if !slices.Equal(requests, tt.wantRequests) {
				t.Errorf("requests: want %q, got %q", tt.wantRequests, requests)
			}
		})
	}
}
