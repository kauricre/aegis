// Copied from github.com/TecharoHQ/samesame v1.0.0 (agent.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/dunglas/httpsfv"
)

var (
	ErrMalformedSignatureAgent = errors.New("samesame: malformed Signature-Agent header")
	ErrSkippedAgentMember      = errors.New("samesame: Signature-Agent member carries parameters")
	ErrInvalidAgentMember      = errors.New("samesame: invalid Signature-Agent member")
)

// AgentMember is one member of a Signature-Agent header.
type AgentMember struct {
	// Key is the dictionary member key. It is empty for the legacy string
	// form of the header.
	Key string

	// Value is the URI string exactly as sent.
	Value string

	// Lookup is where the member's key directory is fetched. Its URLs are nil
	// when the member must be ignored. Err then says why.
	Lookup Lookup

	Err error
}

// SignatureAgent is a parsed Signature-Agent header.
type SignatureAgent struct {
	// Legacy is true when the header used the deprecated String Item form.
	// Each field line is then one member with an empty Key.
	Legacy bool

	// Members are in header order. A dictionary member that carries
	// parameters is kept with Err set, so that a signature covering it is
	// told apart from one covering a member the header does not have.
	Members []AgentMember
}

// ParseSignatureAgent parses the Signature-Agent header in h as Cloudflare's
// web-bot-auth crate 0.9.0 does (parse_signature_agent_headers). It returns
// nil and no error when the header is absent. An empty header, a member that
// is not a String, and a kept member that is not an https URL with a host fail
// the whole header. Members that are well-formed but unusable are kept with
// Lookup empty and Err set, so callers can report why a signature could not be
// attributed.
func ParseSignatureAgent(h http.Header) (*SignatureAgent, error) {
	values := h.Values(HeaderSignatureAgent)
	if len(values) == 0 {
		return nil, nil
	}

	// Protocol draft Section 5.2.1 tells the forms apart by the double quote
	// that begins a String Item and never a Dictionary member key. The header
	// is legacy only when every field line is, and each line is then one item.
	legacy := true
	for _, v := range values {
		if !strings.HasPrefix(strings.TrimLeft(v, " \t"), `"`) {
			legacy = false
		}
	}

	if legacy {
		result := &SignatureAgent{Legacy: true}
		for _, v := range values {
			item, err := httpsfv.UnmarshalItem([]string{v})
			if err != nil {
				return nil, fmt.Errorf("%w: %w", ErrMalformedSignatureAgent, err)
			}
			if len(item.Params.Names()) != 0 {
				return nil, fmt.Errorf("%w: legacy value carries parameters", ErrMalformedSignatureAgent)
			}
			value, _ := item.Value.(string)
			m, err := newAgentMember("", value, true)
			if err != nil {
				return nil, err
			}
			result.Members = append(result.Members, m)
		}
		return result, nil
	}

	// All lines form one dictionary before any member is checked, so a member
	// that a later line replaces is gone even when the replacement is skipped.
	dict, err := httpsfv.UnmarshalDictionary(values)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedSignatureAgent, err)
	}
	names := dict.Names()
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: header is empty", ErrMalformedSignatureAgent)
	}

	result := &SignatureAgent{Members: make([]AgentMember, 0, len(names))}
	for _, key := range names {
		m, _ := dict.Get(key)
		item, ok := m.(httpsfv.Item)
		if !ok {
			return nil, fmt.Errorf("%w: member %q is an inner list", ErrMalformedSignatureAgent, key)
		}
		value, ok := item.Value.(string)
		if !ok {
			return nil, fmt.Errorf("%w: member %q is not a String", ErrMalformedSignatureAgent, key)
		}

		// Protocol draft Section 5.2.1 says a verifier MUST ignore a member
		// that carries parameters. Its value is not checked.
		if len(item.Params.Names()) != 0 {
			result.Members = append(result.Members, AgentMember{
				Key:   key,
				Value: value,
				Err:   fmt.Errorf("%w: member %q", ErrSkippedAgentMember, key),
			})
			continue
		}

		member, err := newAgentMember(key, value, false)
		if err != nil {
			return nil, err
		}
		result.Members = append(result.Members, member)
	}

	return result, nil
}

// newAgentMember returns the member with value, and the lookup of its key
// directory. A value with a path other than "/" is a JWK Set URL, fetched as
// sent. An origin is fetched at its well-known path, and the dictionary form
// falls back to the origin itself when that path is absent, as Cloudflare's
// tools do.
func newAgentMember(key, value string, legacy bool) (AgentMember, error) {
	u, err := discoveryURL(value)
	if err != nil {
		return AgentMember{}, err
	}

	m := AgentMember{Key: key, Value: value}
	switch {
	case u.User != nil:
		m.Err = fmt.Errorf("%w: %q has userinfo", ErrInvalidAgentMember, value)
		return m, nil
	case u.Fragment != "" || strings.Contains(value, "#"):
		m.Err = fmt.Errorf("%w: %q has a fragment", ErrInvalidAgentMember, value)
		return m, nil
	}

	wellKnown := &url.URL{Scheme: "https", Host: u.Host, Path: WellKnownPath}
	switch {
	case u.Path != "" && u.Path != "/":
		m.Lookup = Lookup{URLs: []*url.URL{u}}
	case legacy:
		m.Lookup = Lookup{URLs: []*url.URL{wellKnown}}
	default:
		m.Lookup = Lookup{URLs: []*url.URL{wellKnown, u}}
	}
	return m, nil
}

// discoveryURL checks value as Cloudflare's web-bot-auth crate 0.9.0 does
// (validate_discovery_uri). The host is read from the raw text before URL
// parsing can repair it. It returns value parsed, with the host lowercased and
// the default port dropped.
func discoveryURL(value string) (*url.URL, error) {
	scheme, rest, _ := strings.Cut(value, ":")
	if !strings.EqualFold(scheme, "https") {
		return nil, fmt.Errorf("%w: %q does not use https", ErrMalformedSignatureAgent, value)
	}
	authority, ok := strings.CutPrefix(rest, "//")
	if i := strings.IndexAny(authority, `/\?#`); i >= 0 {
		authority = authority[:i]
	}
	if !ok || authority == "" {
		return nil, fmt.Errorf("%w: %q names no host", ErrMalformedSignatureAgent, value)
	}

	u, err := url.Parse(value)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMalformedSignatureAgent, err)
	}
	// Host is not empty for an authority that is only a port, such as :443.
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: %q names no host", ErrMalformedSignatureAgent, value)
	}
	u.Host = strings.ToLower(strings.TrimSuffix(u.Host, ":443"))
	return u, nil
}

// member returns the member a signature covers, and whether a keyed component
// covers it and with which key. It chooses as Cloudflare's web-bot-auth crate
// 0.9.0 does (resolve_signature_agents). The covered component's key names
// the member, never the signature label, because a proxy may relabel the
// signature but not the signed member (protocol draft Section 6.6.1). Only
// when several keys are covered does the one equal to label win.
//
// A member the signature covers but must ignore is returned with Err set. The
// error is ErrProfile when the signature covers no member of the header or
// cannot be attributed to one.
func (sa *SignatureAgent) member(label string, bare bool, keys []string) (m AgentMember, key string, keyed bool, err error) {
	// keyed is kept apart from key, because a covered key="" names no member
	// and must not count as the bare component.
	switch {
	case sa.Legacy && bare, len(keys) == 0:
	case len(keys) == 1:
		key, keyed = keys[0], true
	case slices.Contains(keys, label):
		key, keyed = label, true
	default:
		return AgentMember{}, "", false, fmt.Errorf("%w: signature must cover its own Signature-Agent member", ErrProfile)
	}

	if !keyed {
		var kept []AgentMember
		for _, m := range sa.Members {
			if !errors.Is(m.Err, ErrSkippedAgentMember) {
				kept = append(kept, m)
			}
		}
		switch len(kept) {
		case 0:
			return AgentMember{Err: fmt.Errorf("%w: every member", ErrSkippedAgentMember)}, "", false, nil
		case 1:
			return kept[0], "", false, nil
		default:
			// Cloudflare's crate hands every member to its caller. Aegis
			// attributes a request to one key directory and does not guess
			// which.
			return AgentMember{}, "", false, fmt.Errorf("%w: signature-agent covered without a key names %d members", ErrProfile, len(kept))
		}
	}

	if sa.Legacy {
		// Legacy members have no key, so a keyed component covers none.
		return AgentMember{Err: fmt.Errorf("%w: legacy value covered with key %q", ErrInvalidAgentMember, key)}, key, true, nil
	}
	for _, m := range sa.Members {
		if m.Key == key {
			return m, key, true, nil
		}
	}
	return AgentMember{}, "", false, fmt.Errorf("%w: covered Signature-Agent member %q is missing", ErrProfile, key)
}
