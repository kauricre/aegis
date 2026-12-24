// Copied from github.com/TecharoHQ/samesame v1.0.0 (agent_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.
// Holds tests ported from Rust from github.com/cloudflare/web-bot-auth 0.9.0, Copyright (c) 2025 Cloudflare, Inc., Apache-2.0, and changed for Aegis.

package wba

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"slices"
	"testing"

	"github.com/dunglas/httpsfv"
)

// wantMember is what a test expects of an AgentMember. urls are the lookup's
// URLs, and ignored is set when the member has none.
type wantMember struct {
	key, value string
	urls       []string
	ignored    error
}

func checkMember(t *testing.T, got AgentMember, want wantMember) {
	t.Helper()

	if got.Key != want.key || got.Value != want.value {
		t.Errorf("member: want %q=%q, got %q=%q", want.key, want.value, got.Key, got.Value)
	}
	var urls []string
	for _, u := range got.Lookup.URLs {
		urls = append(urls, u.String())
	}
	if !slices.Equal(urls, want.urls) {
		t.Errorf("member %q lookup: want %q, got %q", want.key, want.urls, urls)
	}
	switch {
	case want.ignored == nil && got.Err != nil:
		t.Errorf("member %q: want no error, got %v", want.key, got.Err)
	case want.ignored != nil && !errors.Is(got.Err, want.ignored):
		t.Errorf("member %q: want %v, got %v", want.key, want.ignored, got.Err)
	}
}

func TestParseSignatureAgent(t *testing.T) {
	t.Parallel()

	const wk = WellKnownPath
	for _, tt := range []struct {
		name       string
		header     []string
		err        error
		wantNil    bool
		wantLegacy bool
		want       []wantMember
	}{
		{
			name:    "absent",
			wantNil: true,
		},
		{
			name:   "E.2.1 dictionary form",
			header: []string{`agent2="https://signature-agent.test"`},
			want:   []wantMember{{key: "agent2", value: "https://signature-agent.test", urls: []string{"https://signature-agent.test" + wk, "https://signature-agent.test"}}},
		},
		{
			name:       "E.2.2 legacy string form",
			header:     []string{`"https://signature-agent.test"`},
			wantLegacy: true,
			want:       []wantMember{{value: "https://signature-agent.test", urls: []string{"https://signature-agent.test" + wk}}},
		},
		{
			name:   "trailing slash is an origin",
			header: []string{`sig1="https://signature-agent.test/"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test/", urls: []string{"https://signature-agent.test" + wk, "https://signature-agent.test/"}}},
		},
		{
			name:   "origin with a query",
			header: []string{`sig1="https://signature-agent.test?x=1"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test?x=1", urls: []string{"https://signature-agent.test" + wk, "https://signature-agent.test?x=1"}}},
		},
		{
			name:   "non-default port",
			header: []string{`sig1="https://signature-agent.test:8443"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test:8443", urls: []string{"https://signature-agent.test:8443" + wk, "https://signature-agent.test:8443"}}},
		},
		{
			name:   "default port is dropped",
			header: []string{`sig1="https://signature-agent.test:443/jwks.json"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test:443/jwks.json", urls: []string{"https://signature-agent.test/jwks.json"}}},
		},
		{
			// The host check reads the hostname, which Go gives without the
			// brackets and the port.
			name:   "IPv6 literal names a host",
			header: []string{`sig1="https://[::1]:443/x"`},
			want:   []wantMember{{key: "sig1", value: "https://[::1]:443/x", urls: []string{"https://[::1]/x"}}},
		},
		{
			name:   "scheme and host are lowercased, the path is not",
			header: []string{`sig1="HTTPS://Signature-Agent.TEST/Keys"`},
			want:   []wantMember{{key: "sig1", value: "HTTPS://Signature-Agent.TEST/Keys", urls: []string{"https://signature-agent.test/Keys"}}},
		},
		{
			name:   "JWK Set URL is fetched as sent",
			header: []string{`sig1="https://signature-agent.test/jwks.json?v=1"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test/jwks.json?v=1", urls: []string{"https://signature-agent.test/jwks.json?v=1"}}},
		},
		{
			name:   "well-known URL is fetched as sent",
			header: []string{`sig1="https://signature-agent.test` + wk + `"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test" + wk, urls: []string{"https://signature-agent.test" + wk}}},
		},
		{
			name:       "legacy JWK Set URL",
			header:     []string{`"https://signature-agent.test/jwks.json"`},
			wantLegacy: true,
			want:       []wantMember{{value: "https://signature-agent.test/jwks.json", urls: []string{"https://signature-agent.test/jwks.json"}}},
		},
		{
			// accepts_legacy_signature_agent
			name:       "legacy value keeps its spelling",
			header:     []string{`"HTTPS://signature-agent.test"`},
			wantLegacy: true,
			want:       []wantMember{{value: "HTTPS://signature-agent.test", urls: []string{"https://signature-agent.test" + wk}}},
		},
		{
			// test_signature_agents_are_parsed_with_fallback. Verifying a
			// signature that covers both is a different matter, see
			// TestSignatureAgentMember.
			name:       "legacy value on two lines",
			header:     []string{`"https://myexample.com"`, `"https://myexample2.com"`},
			wantLegacy: true,
			want: []wantMember{
				{value: "https://myexample.com", urls: []string{"https://myexample.com" + wk}},
				{value: "https://myexample2.com", urls: []string{"https://myexample2.com" + wk}},
			},
		},
		{
			name:   "members split across lines",
			header: []string{`a="https://a.test"`, `b="https://b.test/k"`},
			want: []wantMember{
				{key: "a", value: "https://a.test", urls: []string{"https://a.test" + wk, "https://a.test"}},
				{key: "b", value: "https://b.test/k", urls: []string{"https://b.test/k"}},
			},
		},
		{
			// parses_signature_agent_field_lines_without_reviving_replaced_members.
			// The crate leaves a out. Aegis keeps it as skipped, so a
			// signature that covers it gets key_unknown rather than profile.
			name:   "a replaced member is not revived",
			header: []string{`a="https://old.example", b="http://replaced.example"`, `a="https://ignored.example";unknown, b="https://new.example"`},
			want: []wantMember{
				{key: "a", value: "https://ignored.example", ignored: ErrSkippedAgentMember},
				{key: "b", value: "https://new.example", urls: []string{"https://new.example" + wk, "https://new.example"}},
			},
		},
		{
			// ignores_removed_discovery_types
			name:   "type directory and jwks_uri are skipped",
			header: []string{`a="https://example.com";type=directory, b="https://example.com";type=jwks_uri`},
			want: []wantMember{
				{key: "a", value: "https://example.com", ignored: ErrSkippedAgentMember},
				{key: "b", value: "https://example.com", ignored: ErrSkippedAgentMember},
			},
		},
		{
			// Aegis does not implement type=cimd, which Cloudflare's crate
			// keeps.
			name:   "type cimd is skipped",
			header: []string{`sig1="https://signature-agent.test/card";type=cimd`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test/card", ignored: ErrSkippedAgentMember}},
		},
		{
			name:   "a skipped member's value is not checked",
			header: []string{`sig1="http://signature-agent.test";x="y"`},
			want:   []wantMember{{key: "sig1", value: "http://signature-agent.test", ignored: ErrSkippedAgentMember}},
		},
		{
			name:   "userinfo",
			header: []string{`sig1="https://user@signature-agent.test"`},
			want:   []wantMember{{key: "sig1", value: "https://user@signature-agent.test", ignored: ErrInvalidAgentMember}},
		},
		{
			name:   "fragment",
			header: []string{`sig1="https://signature-agent.test/jwks.json#k"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test/jwks.json#k", ignored: ErrInvalidAgentMember}},
		},
		{
			name:   "empty fragment",
			header: []string{`sig1="https://signature-agent.test#"`},
			want:   []wantMember{{key: "sig1", value: "https://signature-agent.test#", ignored: ErrInvalidAgentMember}},
		},
		// rejects_empty_signature_agent
		{name: "empty header", header: []string{``}, err: ErrMalformedSignatureAgent},
		// rejects_mixed_legacy_and_dictionary_field_lines
		{name: "legacy line then dictionary line", header: []string{`"https://legacy.example"`, `a="https://current.example"`}, err: ErrMalformedSignatureAgent},
		{name: "dictionary line then legacy line", header: []string{`a="https://current.example"`, `"https://legacy.example"`}, err: ErrMalformedSignatureAgent},
		// rejects_https_signature_agent_without_an_authority. Its second
		// value carries type=cimd, which Aegis skips without checking.
		{name: "https without slashes", header: []string{`sig1="https:signature-agent.test"`}, err: ErrMalformedSignatureAgent},
		{name: "backslash for the authority", header: []string{`sig1="https://\\signature-agent.test"`}, err: ErrMalformedSignatureAgent},
		{name: "empty authority", header: []string{`"https:///signature-agent.test"`}, err: ErrMalformedSignatureAgent},
		{name: "userinfo without a host", header: []string{`sig1="https://user@/jwks.json"`}, err: ErrMalformedSignatureAgent},
		{name: "default port without a host", header: []string{`sig1="https://:443/jwks.json"`}, err: ErrMalformedSignatureAgent},
		{name: "other port without a host", header: []string{`sig1="https://:8443"`}, err: ErrMalformedSignatureAgent},
		{name: "empty port without a host", header: []string{`sig1="https://:/x"`}, err: ErrMalformedSignatureAgent},
		{name: "legacy default port without a host", header: []string{`"https://:443/jwks.json"`}, err: ErrMalformedSignatureAgent},
		{name: "legacy other port without a host", header: []string{`"https://:8443"`}, err: ErrMalformedSignatureAgent},
		{name: "legacy empty port without a host", header: []string{`"https://:/x"`}, err: ErrMalformedSignatureAgent},
		{name: "http scheme", header: []string{`sig1="http://signature-agent.test"`}, err: ErrMalformedSignatureAgent},
		{name: "data URI", header: []string{`sig1="data:application/http-message-signatures-directory+json;utf8,{}"`}, err: ErrMalformedSignatureAgent},
		{name: "one bad member fails the header", header: []string{`a="https://a.test", b="http://b.test"`}, err: ErrMalformedSignatureAgent},
		{name: "token value", header: []string{`sig1=signature-agent`}, err: ErrMalformedSignatureAgent},
		{name: "integer value", header: []string{`sig1=1`}, err: ErrMalformedSignatureAgent},
		{name: "byte sequence value", header: []string{`sig1=:AA==:`}, err: ErrMalformedSignatureAgent},
		{name: "inner list value", header: []string{`sig1=("https://signature-agent.test")`}, err: ErrMalformedSignatureAgent},
		{name: "legacy value with a parameter", header: []string{`"https://signature-agent.test";x`}, err: ErrMalformedSignatureAgent},
		{name: "not a structured field", header: []string{`sig1="unterminated`}, err: ErrMalformedSignatureAgent},
		{name: "legacy form not a structured field", header: []string{`"https://a.test" trailing`}, err: ErrMalformedSignatureAgent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			h := http.Header{}
			for _, v := range tt.header {
				h.Add(HeaderSignatureAgent, v)
			}

			sa, err := ParseSignatureAgent(h)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Errorf("want %v, got %v", tt.err, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseSignatureAgent: %v", err)
			}
			if tt.wantNil {
				if sa != nil {
					t.Errorf("want nil, got %+v", sa)
				}
				return
			}

			if sa.Legacy != tt.wantLegacy {
				t.Errorf("legacy: want %v, got %v", tt.wantLegacy, sa.Legacy)
			}
			if len(sa.Members) != len(tt.want) {
				t.Fatalf("want %d members, got %+v", len(tt.want), sa.Members)
			}
			for i, want := range tt.want {
				checkMember(t, sa.Members[i], want)
			}
		})
	}
}

// parses_signature_agent_vectors, with the vectors of
// web_bot_auth_signature_agent_v2.json.
func TestParseSignatureAgentVectors(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../../testdata/cloudflare/web_bot_auth_signature_agent_v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Name    string `json:"name"`
		Header  string `json:"header"`
		Entries []struct {
			Label string `json:"label"`
			URI   string `json:"uri"`
			Type  string `json:"type"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) != 4 {
		t.Fatalf("want 4 vectors, got %d", len(vectors))
	}

	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			t.Parallel()

			sa, err := ParseSignatureAgent(http.Header{HeaderSignatureAgent: {v.Header}})
			if err != nil {
				t.Fatalf("ParseSignatureAgent: %v", err)
			}
			if sa.Legacy || len(sa.Members) != len(v.Entries) {
				t.Fatalf("want %d dictionary members, got %+v", len(v.Entries), sa)
			}
			for i, e := range v.Entries {
				m := sa.Members[i]
				if m.Key != e.Label || m.Value != e.URI {
					t.Errorf("member: want %q=%q, got %q=%q", e.Label, e.URI, m.Key, m.Value)
				}
				// The crate keeps a type=cimd member. Aegis skips it.
				if (e.Type != "") != errors.Is(m.Err, ErrSkippedAgentMember) {
					t.Errorf("member %q with type %q: got error %v", m.Key, e.Type, m.Err)
				}
			}
		})
	}
}

// Ports of the resolve_signature_agents tests of Cloudflare's web-bot-auth
// crate 0.9.0 (src/lib.rs), which parse and never verify. They check the
// member a signature covers before any key is fetched.
func TestSignatureAgentMember(t *testing.T) {
	t.Parallel()

	const wk = WellKnownPath
	for _, tt := range []struct {
		name       string
		header     []string
		label      string // sig1 when empty
		components string // covered after "@authority"
		err        error
		want       wantMember
	}{
		// checks_nested_coverage_and_selects_the_outer_signature_agent
		{
			name:       "two keys, the label's applies",
			header:     []string{`agent="https://agent.example", browser="https://browser.example"`},
			label:      "browser",
			components: `"signature-agent";key="agent" "signature-agent";key="browser" "signature";key="agent" "signature-input";key="agent" "@path"`,
			want:       wantMember{key: "browser", value: "https://browser.example", urls: []string{"https://browser.example" + wk, "https://browser.example"}},
		},
		{
			name:       "two keys in the other order, the label's applies",
			header:     []string{`agent="https://agent.example", browser="https://browser.example"`},
			label:      "browser",
			components: `"signature-agent";key="browser" "signature-agent";key="agent" "signature-input";key="agent" "signature";key="agent" "@path"`,
			want:       wantMember{key: "browser", value: "https://browser.example", urls: []string{"https://browser.example" + wk, "https://browser.example"}},
		},
		{
			name:       "two keys, neither the label's",
			header:     []string{`agent="https://agent.example", browser="https://browser.example"`},
			components: `"signature-agent";key="agent" "signature-agent";key="browser"`,
			err:        ErrProfile,
		},
		{
			name:       "one key that is not the label",
			header:     []string{`agent2="https://signature-agent.test"`},
			label:      "sig2",
			components: `"signature-agent";key="agent2"`,
			want:       wantMember{key: "agent2", value: "https://signature-agent.test", urls: []string{"https://signature-agent.test" + wk, "https://signature-agent.test"}},
		},
		// later_signature_agent_members_replace_earlier_values
		{
			name:       "later line replaces a member, keyed",
			header:     []string{`agent1="https://unsigned.example"`, `agent1="https://signed.example"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://signed.example", urls: []string{"https://signed.example" + wk, "https://signed.example"}},
		},
		{
			name:       "later line replaces a member, bare",
			header:     []string{`agent1="https://unsigned.example"`, `agent1="https://signed.example"`},
			components: `"signature-agent"`,
			want:       wantMember{key: "agent1", value: "https://signed.example", urls: []string{"https://signed.example" + wk, "https://signed.example"}},
		},
		{
			name:       "later member on one line replaces a member",
			header:     []string{`agent1="https://unsigned.example", agent1="https://signed.example"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://signed.example", urls: []string{"https://signed.example" + wk, "https://signed.example"}},
		},
		{
			// The crate fails with "resolved to no supported discovery
			// URIs".
			name:       "later line replaces a member with a skipped one, keyed",
			header:     []string{`agent1="https://unsigned.example"`, `agent1="https://signed.example";unknown`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://signed.example", ignored: ErrSkippedAgentMember},
		},
		{
			name:       "later line replaces a member with a skipped one, bare",
			header:     []string{`agent1="https://unsigned.example"`, `agent1="https://signed.example";unknown`},
			components: `"signature-agent"`,
			want:       wantMember{ignored: ErrSkippedAgentMember},
		},
		// signature_agent_requires_matching_header_coverage
		{name: "covered with tr", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";tr`, err: ErrProfile},
		{name: "covered with req", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";req`, err: ErrProfile},
		{name: "covered with key and tr", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";key="agent1";tr`, err: ErrProfile},
		{name: "covered with key and req", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";key="agent1";req`, err: ErrProfile},
		{name: "covered member missing", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";key="missing"`, err: ErrProfile},
		// The crate fails this for not covering Signature-Agent, Aegis for a
		// key that is not a String.
		{name: "covered with a Boolean key", header: []string{`agent1="https://example.com"`}, components: `"signature-agent";key=?1`, err: ErrMalformedSignature},
		// signature_agent_ignores_uncovered_members
		{
			name:       "component with other parameters is ignored",
			header:     []string{`agent1="https://signed.example", agent2="https://other.example"`},
			components: `"signature-agent";tr;key="agent2" "signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://signed.example", urls: []string{"https://signed.example" + wk, "https://signed.example"}},
		},
		{
			name:       "component with other parameters is ignored, covered member skipped",
			header:     []string{`agent1="https://signed.example", agent2="https://other.example"`, `agent1="https://ignored.example";unknown`},
			components: `"signature-agent";tr;key="agent2" "signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://ignored.example", ignored: ErrSkippedAgentMember},
		},
		// test_signature_agents_are_required_in_signature_input
		{name: "not covered", header: []string{`"https://myexample.com"`}, err: ErrProfile},
		// test_malformed_signature_agents_are_rejected
		{name: "malformed header", header: []string{`not a structured field`}, components: `"signature-agent";key="agent1"`, err: ErrMalformedSignatureAgent},
		// test_signature_agent_discovery_types_are_parsed
		{
			name:       "origin",
			header:     []string{`agent1="https://directory.example"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://directory.example", urls: []string{"https://directory.example" + wk, "https://directory.example"}},
		},
		{
			name:       "JWK Set URL",
			header:     []string{`agent1="https://directory.example/jwks.json"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://directory.example/jwks.json", urls: []string{"https://directory.example/jwks.json"}},
		},
		{
			name:       "well-known URL",
			header:     []string{`agent1="https://directory.example` + wk + `"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://directory.example" + wk, urls: []string{"https://directory.example" + wk}},
		},
		{
			name:       "card",
			header:     []string{`agent1="https://directory.example/card";type=cimd`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://directory.example/card", ignored: ErrSkippedAgentMember},
		},
		// test_signature_agents_are_parsed_with_fallback. The crate returns
		// both links to its caller. Aegis does not pick one.
		{
			name:       "two legacy lines covered",
			header:     []string{`"https://myexample.com"`, `"https://myexample2.com"`},
			components: `"signature-agent"`,
			err:        ErrProfile,
		},
		{
			name:       "two members covered without a key",
			header:     []string{`first="https://signature-agent.test", second="https://other-agent.test"`},
			components: `"signature-agent"`,
			err:        ErrProfile,
		},
		{
			name:       "one legacy line covered",
			header:     []string{`"https://myexample.com"`},
			components: `"signature-agent"`,
			want:       wantMember{value: "https://myexample.com", urls: []string{"https://myexample.com" + wk}},
		},
		{
			name:       "legacy covered with a key",
			header:     []string{`"https://myexample.com"`},
			components: `"signature-agent";key="sig1"`,
			want:       wantMember{ignored: ErrInvalidAgentMember},
		},
		{
			name:       "legacy covered with an empty key",
			header:     []string{`"https://myexample.com"`},
			components: `"signature-agent";key=""`,
			want:       wantMember{ignored: ErrInvalidAgentMember},
		},
		{
			// A dictionary key is never empty, so no member has it.
			name:       "dictionary covered with an empty key",
			header:     []string{`sig1="https://myexample.com"`},
			components: `"signature-agent";key=""`,
			err:        ErrProfile,
		},
		// test_signature_agents_are_parsed_correctly
		{
			name:       "the covered member of two",
			header:     []string{`agent1="https://myexample.com", agent2="https://example2.com"`},
			components: `"signature-agent";key="agent1"`,
			want:       wantMember{key: "agent1", value: "https://myexample.com", urls: []string{"https://myexample.com" + wk, "https://myexample.com"}},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			label := tt.label
			if label == "" {
				label = "sig1"
			}
			h := http.Header{}
			for _, v := range tt.header {
				h.Add(HeaderSignatureAgent, v)
			}

			m, err := func() (*AgentMember, error) {
				sa, err := ParseSignatureAgent(h)
				if err != nil {
					return nil, err
				}
				sigInputs, err := httpsfv.UnmarshalDictionary([]string{label + `=("@authority" ` + tt.components + `)`})
				if err != nil {
					t.Fatalf("UnmarshalDictionary: %v", err)
				}
				cov, err := coveredComponents(sigInputs, label)
				if err != nil {
					return nil, err
				}
				m, _, _, err := signedMember(sa, label, cov)
				return m, err
			}()
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Errorf("want %v, got %v", tt.err, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("want a member, got %v", err)
			}
			checkMember(t, *m, tt.want)
		})
	}
}

func FuzzParseSignatureAgent(f *testing.F) {
	for _, seed := range []string{
		`agent2="https://signature-agent.test"`,
		`"https://signature-agent.test"`,
		`sig1="https://signature-agent.test/jwks.json";type=jwks_uri`,
		`a="https://a.test", b=("x")`,
		`sig1="https://[::1]:8443"`,
		`sig1="https://u@a.test/k?q#f"`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, value string) {
		sa, err := ParseSignatureAgent(http.Header{HeaderSignatureAgent: []string{value}})
		if err != nil {
			return
		}
		for _, m := range sa.Members {
			if (m.Lookup.URLs == nil) == (m.Err == nil) {
				t.Fatalf("member %+v must have exactly one of a lookup and Err", m)
			}
			for _, u := range m.Lookup.URLs {
				if u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
					t.Fatalf("lookup URL %s is not fetchable", u)
				}
			}
		}
	})
}
