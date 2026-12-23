// Copied from github.com/TecharoHQ/samesame v1.0.0 (verify.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dunglas/httpsfv"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/yaronf/httpsign"
)

const (
	// DefaultMaxValidity is the default longest expires - created window the
	// verifier accepts. The protocol draft recommends signers stay within 24
	// hours (Section 5.2) and leaves the verifier's limit to policy
	// (Appendix C.6).
	DefaultMaxValidity = 24 * time.Hour

	// DefaultClockSkew is the default tolerance for created and expires.
	DefaultClockSkew = time.Minute

	// DefaultMaxSignatures is the default number of web-bot-auth signatures
	// the verifier will look at in one request.
	DefaultMaxSignatures = 4

	// maxComponents is the most components a signature may cover. httpsign
	// v0.7.1 compares each of them with every other one before it checks the
	// signature, so the cost grows with the square of their number. The
	// largest signature in the protocol draft's examples covers seven.
	maxComponents = 64
)

// Lookup is how the key directory of a Signature-Agent member is found. The
// URLs are fetched in order, and each one after the first only when the one
// before it answered 404 or 410.
type Lookup struct {
	URLs []*url.URL
}

// Key identifies the lookup, for caching and coalescing it.
func (l Lookup) Key() string {
	urls := make([]string, len(l.URLs))
	for i, u := range l.URLs {
		urls[i] = u.String()
	}
	// A URL's string holds no space.
	return strings.Join(urls, " ")
}

// IdentifierOf returns the identifier of a key directory fetched from u,
// which is u without its query (protocol draft Section 5.5).
func IdentifierOf(u *url.URL) *url.URL {
	id := *u
	id.RawQuery, id.ForceQuery = "", false
	return &id
}

// KeyResolver finds the key directory of a Signature-Agent member and returns
// it with the identifier of the URL it came from. Fetcher implements it.
type KeyResolver interface {
	Resolve(ctx context.Context, lookup Lookup) (*Directory, *url.URL, error)
}

// VerifierOptions configures a Verifier.
type VerifierOptions struct {
	// Resolver fetches key directories named by Signature-Agent. When nil,
	// only StaticKeys are used.
	Resolver KeyResolver

	// StaticKeys are keys known out of band. A request verified with one of
	// them is identified only by its key thumbprint, never by a URL
	// (protocol draft Section 4.3).
	StaticKeys []crypto.PublicKey

	// AllowTestKeys accepts the published test keys in StaticKeys. Only
	// tests should set this.
	AllowTestKeys bool

	// MaxValidity caps expires - created. Zero means DefaultMaxValidity.
	MaxValidity time.Duration

	// ClockSkew is the tolerance applied to created and expires. Zero means
	// DefaultClockSkew.
	ClockSkew time.Duration

	// MaxSignatures caps how many web-bot-auth signatures in one request are
	// examined. Zero means DefaultMaxSignatures.
	MaxSignatures int

	// Algorithms are the algorithms accepted, most preferred first. Of
	// several signatures, the one whose alg comes first here is verified.
	// Empty means AlgMLDSA44 then AlgEd25519, the default of Cloudflare's
	// web-bot-auth crate 0.9.0.
	Algorithms []string

	// NonceStore, when set, rejects signatures whose nonce was already seen.
	NonceStore NonceStore

	// RequireNonce rejects signatures without a nonce. It only makes sense
	// with a NonceStore.
	RequireNonce bool

	// Scheme returns the scheme the client used. Behind a reverse proxy that
	// terminates TLS, set this to read a trusted forwarded header. The
	// default is "https" when r.TLS is set and "http" otherwise.
	Scheme func(r *http.Request) string

	// AllowInsecure accepts signatures on plaintext HTTP requests. The
	// protocol draft (Section 6.1) says origins SHOULD refuse them.
	AllowInsecure bool

	// Now returns the current time. Defaults to time.Now.
	Now func() time.Time
}

// Result describes a verified signature.
type Result struct {
	Outcome Outcome

	// Label is the signature's label in Signature and Signature-Input.
	Label string

	// KeyID is the key thumbprint. When Identifier is nil, it is the only
	// identity the request has.
	KeyID string

	// Identifier is the resolved key directory URL the request is attributed
	// to, or nil when the key came from StaticKeys.
	Identifier *url.URL

	// Key is the public key the signature verified with.
	Key jwk.Key

	Created time.Time
	Expires time.Time
	Nonce   string

	// NonceChecked is true when a NonceStore saw this nonce for the first
	// time. It is false when there was no nonce or no NonceStore.
	NonceChecked bool
}

// Verifier checks web-bot-auth signatures on incoming requests.
type Verifier struct {
	opts   VerifierOptions
	static map[string]Key
}

// NewVerifier creates a Verifier.
func NewVerifier(opts VerifierOptions) (*Verifier, error) {
	if opts.MaxValidity <= 0 {
		opts.MaxValidity = DefaultMaxValidity
	}
	if opts.ClockSkew <= 0 {
		opts.ClockSkew = DefaultClockSkew
	}
	if opts.MaxSignatures <= 0 {
		opts.MaxSignatures = DefaultMaxSignatures
	}
	if len(opts.Algorithms) == 0 {
		opts.Algorithms = []string{AlgMLDSA44, AlgEd25519}
	}
	if opts.Scheme == nil {
		opts.Scheme = func(r *http.Request) string {
			if r.TLS != nil {
				return "https"
			}
			return "http"
		}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.RequireNonce && opts.NonceStore == nil {
		return nil, errors.New("samesame: RequireNonce needs a NonceStore")
	}

	static := make(map[string]Key, len(opts.StaticKeys))
	for i, pub := range opts.StaticKeys {
		k, err := jwk.Import[jwk.Key](pub)
		if err != nil {
			return nil, fmt.Errorf("%w: static key %d: %w", ErrUnsupportedKey, i, err)
		}
		key, err := NewKey(k)
		if err != nil {
			return nil, fmt.Errorf("static key %d: %w", i, err)
		}
		if !opts.AllowTestKeys && IsTestKey(key.ID) {
			return nil, fmt.Errorf("static key %d: %w: %s", i, ErrTestKey, knownTestKeys[key.ID])
		}
		static[key.ID] = key
	}

	return &Verifier{opts: opts, static: static}, nil
}

// Verify checks the web-bot-auth signatures on r. It selects one of them as
// selectSignature describes and verifies only that one. When it does not
// verify, Verify returns a *VerifyError that says why.
func (v *Verifier) Verify(r *http.Request) (*Result, error) {
	if len(r.Header.Values("Signature-Input")) == 0 && len(r.Header.Values("Signature")) == 0 {
		return nil, unverified("", ErrNoSignature)
	}

	if !v.opts.AllowInsecure && v.opts.Scheme(r) != "https" {
		return nil, invalid("", ErrInsecureTransport)
	}

	sigInputs, err := parseSignatureDictionary("Signature-Input", r.Header.Values("Signature-Input"))
	if err != nil {
		return nil, invalid("", err)
	}
	if _, err := parseSignatureDictionary("Signature", r.Header.Values("Signature")); err != nil {
		return nil, invalid("", err)
	}

	// httpsign also fails here when any signature has an alg that is not a
	// String.
	all, err := httpsign.RequestDetailsListByTag(r, TagWebBotAuth)
	if err != nil {
		return nil, invalid("", fmt.Errorf("%w: %w", ErrMalformedSignature, err))
	}
	if len(all) == 0 {
		return nil, unverified("", ErrNoSignature)
	}
	if len(all) > v.opts.MaxSignatures {
		return nil, invalid("", fmt.Errorf("%w: %d, limit is %d", ErrTooManySignatures, len(all), v.opts.MaxSignatures))
	}

	agent, err := ParseSignatureAgent(r.Header)
	if err != nil {
		return nil, invalid("", err)
	}

	details, verr := selectSignature(sigInputs, all, v.opts.Algorithms)
	if verr != nil {
		return nil, verr
	}
	res, verr := v.verifyOne(r, sigInputs, agent, details)
	if verr != nil {
		return nil, verr
	}
	return res, nil
}

// selectSignature picks the one web-bot-auth signature of all to verify, as
// parse_with_algorithms of Cloudflare's web-bot-auth crate 0.9.0 does. A
// signature whose alg is not in algorithms is no candidate. A lone candidate
// is selected with or without alg. Of several, each must have an alg, and the
// one whose alg comes first in algorithms is selected unless another shares
// it. The crate looks at no rank below the best, so a tie there is never
// reached.
func selectSignature(sigInputs *httpsfv.Dictionary, all []*httpsign.MessageDetails, algorithms []string) (*httpsign.MessageDetails, *VerifyError) {
	type candidate struct {
		details *httpsign.MessageDetails
		rank    int // -1 without alg
	}
	var candidates []candidate
	for _, d := range all {
		m, _ := sigInputs.Get(d.Label)
		list, ok := m.(httpsfv.InnerList)
		if !ok {
			return nil, invalid(d.Label, fmt.Errorf("%w: no Signature-Input for %q", ErrMalformedSignature, d.Label))
		}
		rank := -1
		// d.Alg is empty both without alg and with alg="", which names no
		// algorithm.
		if _, hasAlg := list.Params.Get("alg"); hasAlg {
			if rank = slices.Index(algorithms, d.Alg); rank < 0 {
				continue
			}
		}
		candidates = append(candidates, candidate{d, rank})
	}

	switch len(candidates) {
	case 0:
		return nil, unverified("", fmt.Errorf("%w: no signature names one of %s", ErrUnsupportedAlgorithm, strings.Join(algorithms, ", ")))
	case 1:
		return candidates[0].details, nil
	}
	for _, c := range candidates {
		if c.rank < 0 {
			return nil, invalid("", fmt.Errorf("%w: %d signatures and %q has no alg", ErrAmbiguous, len(candidates), c.details.Label))
		}
	}
	slices.SortStableFunc(candidates, func(a, b candidate) int { return a.rank - b.rank })
	if candidates[0].rank == candidates[1].rank {
		return nil, invalid("", fmt.Errorf("%w: %q and %q both have alg %s", ErrAmbiguous, candidates[0].details.Label, candidates[1].details.Label, candidates[0].details.Alg))
	}
	return candidates[0].details, nil
}

// parseSignatureDictionary parses all lines of the Signature or
// Signature-Input field as one dictionary. RFC 9421 Sections 4.1 and 4.2 allow
// each label once across all lines.
func parseSignatureDictionary(field string, lines []string) (*httpsfv.Dictionary, error) {
	d, err := httpsfv.UnmarshalDictionary(lines)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrMalformedSignature, field, err)
	}
	if names := len(d.Names()); names > 0 && names != dictionaryMembers(lines) {
		return nil, fmt.Errorf("%w: label repeated in %s", ErrMalformedSignature, field)
	}
	return d, nil
}

// dictionaryMembers counts the members of the dictionary in lines, which
// httpsfv has already accepted. httpsfv keeps only the last member of a
// repeated key, so the count comes from the text. In a valid dictionary every
// comma outside a String or Display String separates two members, and no other
// bare item, key or parameter can hold a comma or a quote.
//
// The scan follows the lexer of httpsfv v1.1.1 for those two types. A String
// opens at a quote and takes a backslash escape. A Display String opens at a
// percent sign followed by a quote and ends at the next quote, and a backslash
// in it is an ordinary byte. Outside both, a percent sign followed by a quote
// always opens a Display String, because a quote cannot follow a Token in a
// valid dictionary.
func dictionaryMembers(lines []string) int {
	const (
		outside = iota
		inString
		inDisplayString
	)
	s := strings.Join(lines, ",")
	n := 1
	state := outside
	for i := 0; i < len(s); i++ {
		switch state {
		case outside:
			switch {
			case s[i] == ',':
				n++
			case s[i] == '"':
				state = inString
			case s[i] == '%' && i+1 < len(s) && s[i+1] == '"':
				state = inDisplayString
				i++
			}
		case inString:
			switch s[i] {
			case '\\':
				i++
			case '"':
				state = outside
			}
		case inDisplayString:
			if s[i] == '"' {
				state = outside
			}
		}
	}
	return n
}

// componentID is the identity of a covered component as Cloudflare's
// web-bot-auth crate compares them. The name is lowercased and a Boolean
// parameter that is false counts as absent.
func componentID(name string, params *httpsfv.Params) (string, error) {
	id := httpsfv.NewItem(strings.ToLower(name))
	for _, k := range params.Names() {
		if v, _ := params.Get(k); v != false {
			id.Params.Add(k, v)
		}
	}
	return httpsfv.Marshal(id)
}

// covered is what verifyOne needs to know about a signature's covered
// components, read from Signature-Input.
type covered struct {
	components int // how many are covered

	authority, targetURI bool

	// signsTargetURI is true when @target-uri is covered, with or without
	// parameters.
	signsTargetURI bool

	// agentCovered is true when a signature-agent component has no parameter
	// or only key. agentBare is true when one has no parameter, and agentKeys
	// holds the key of each one whose only parameter is key.
	agentCovered bool
	agentBare    bool
	agentKeys    []string
}

func coveredComponents(sigInputs *httpsfv.Dictionary, label string) (covered, error) {
	var c covered

	m, ok := sigInputs.Get(label)
	if !ok {
		return c, fmt.Errorf("%w: no Signature-Input for %q", ErrMalformedSignature, label)
	}
	list, ok := m.(httpsfv.InnerList)
	if !ok {
		return c, fmt.Errorf("%w: Signature-Input %q is not an inner list", ErrMalformedSignature, label)
	}
	c.components = len(list.Items)

	seen := make(map[string]bool, len(list.Items))
	for _, item := range list.Items {
		name, ok := item.Value.(string)
		if !ok {
			return c, fmt.Errorf("%w: component is not a string", ErrMalformedSignature)
		}

		// RFC 9421 Section 2.5 allows each component once.
		id, err := componentID(name, item.Params)
		if err != nil {
			return c, fmt.Errorf("%w: %w", ErrMalformedSignature, err)
		}
		if seen[id] {
			return c, fmt.Errorf("%w: component %s covered twice", ErrMalformedSignature, id)
		}
		seen[id] = true

		if name == "@target-uri" {
			c.signsTargetURI = true
		}

		// Cloudflare's web-bot-auth crate 0.9.0 counts @authority and
		// @target-uri only without parameters, which is also how verifyOne
		// asks httpsign to check them.
		switch {
		case name == "@authority" && len(item.Params.Names()) == 0:
			c.authority = true
		case name == "@target-uri" && len(item.Params.Names()) == 0:
			c.targetURI = true
		case name == "signature-agent":
			k, keyed := item.Params.Get("key")
			if keyed {
				if _, ok := k.(string); !ok {
					return c, fmt.Errorf("%w: signature-agent key is not a string", ErrMalformedSignature)
				}
			}
			// Cloudflare's web-bot-auth crate 0.9.0 ignores a signature-agent
			// component with any other parameter.
			switch len(item.Params.Names()) {
			case 0:
				c.agentCovered, c.agentBare = true, true
			case 1:
				if keyed {
					c.agentCovered = true
					c.agentKeys = append(c.agentKeys, k.(string))
				}
			}
		}
	}

	return c, nil
}

// checkNestedCoverage applies check_nested_coverage of Cloudflare's
// web-bot-auth crate 0.9.0 to the signature labelled label. When it covers
// another signature X as "signature";key="X", it must also cover X's
// Signature-Input member and every component X covers, or X's own covered
// components would go unsigned by it.
func checkNestedCoverage(sigInputs *httpsfv.Dictionary, label string) error {
	// coveredComponents has already checked that label's member is an inner
	// list.
	m, _ := sigInputs.Get(label)
	outer, _ := m.(httpsfv.InnerList)
	// Built on the first covered signature, so a request that covers none
	// pays nothing. A scan per component instead would make this quadratic in
	// the header size.
	var have map[string]bool
	for _, item := range outer.Items {
		name, _ := item.Value.(string)
		if !strings.EqualFold(name, "signature") {
			continue
		}
		// The crate drops a Boolean parameter that is false before it counts
		// the parameters, as componentID does.
		var params []string
		for _, n := range item.Params.Names() {
			if v, _ := item.Params.Get(n); v != false {
				params = append(params, n)
			}
		}
		if !slices.Equal(params, []string{"key"}) {
			continue
		}
		k, _ := item.Params.Get("key")
		key, ok := k.(string)
		if !ok {
			continue
		}

		m, _ := sigInputs.Get(key)
		inner, ok := m.(httpsfv.InnerList)
		if !ok {
			return fmt.Errorf("%w: covered signature %q has no Signature-Input inner list", ErrProfile, key)
		}
		if have == nil {
			have = make(map[string]bool, len(outer.Items))
			for _, it := range outer.Items {
				id, err := itemKey(it)
				if err != nil {
					return fmt.Errorf("%w: %w", ErrMalformedSignature, err)
				}
				have[id] = true
			}
		}
		input := httpsfv.NewItem("signature-input")
		input.Params.Add("key", key)
		if id, _ := itemKey(input); !have[id] {
			return fmt.Errorf("%w: covered signature %q without its Signature-Input member", ErrProfile, key)
		}
		for _, c := range inner.Items {
			id, err := itemKey(c)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrMalformedSignature, err)
			}
			if !have[id] {
				return fmt.Errorf("%w: covered signature %q has a component that is not covered", ErrProfile, key)
			}
		}
	}
	return nil
}

// itemKey returns the identity of an item as Cloudflare's web-bot-auth crate
// 0.9.0 compares them, which is its value and its parameters as a set. The
// parameters are serialized sorted by name. A structured field serialization
// parses back to the item it came from, so two items get one key only when
// they are equal.
func itemKey(it httpsfv.Item) (string, error) {
	id := httpsfv.NewItem(zeroSign(it.Value))
	for _, n := range slices.Sorted(slices.Values(it.Params.Names())) {
		v, _ := it.Params.Get(n)
		id.Params.Add(n, zeroSign(v))
	}
	return httpsfv.Marshal(id)
}

// zeroSign turns the Decimal -0.0 into 0.0. The two are equal but serialize
// differently.
func zeroSign(v any) any {
	if d, ok := v.(float64); ok && d == 0 {
		return 0.0
	}
	return v
}

// signedMember returns the Signature-Agent member that the signature labelled
// label covers, and whether a keyed component covers it and with which key.
// The member is nil when the request has no Signature-Agent.
func signedMember(agent *SignatureAgent, label string, cov covered) (*AgentMember, string, bool, error) {
	if agent == nil {
		return nil, "", false, nil
	}
	// Protocol draft Section 5.2.1 requires the member to be signed.
	if !cov.agentCovered {
		return nil, "", false, fmt.Errorf("%w: Signature-Agent is not covered", ErrProfile)
	}
	m, key, keyed, err := agent.member(label, cov.agentBare, cov.agentKeys)
	if err != nil {
		return nil, "", false, err
	}
	return &m, key, keyed, nil
}

func (v *Verifier) verifyOne(r *http.Request, sigInputs *httpsfv.Dictionary, agent *SignatureAgent, d *httpsign.MessageDetails) (*Result, *VerifyError) {
	label := d.Label
	now := v.opts.Now()

	// Protocol draft Section 5.2: created, expires, and keyid are required,
	// and at least one of @authority or @target-uri must be covered.
	if d.KeyID == nil || *d.KeyID == "" {
		return nil, invalid(label, fmt.Errorf("%w: no keyid", ErrProfile))
	}
	if d.Created == nil || d.Expires == nil {
		return nil, invalid(label, fmt.Errorf("%w: created and expires are required", ErrProfile))
	}
	keyID := *d.KeyID

	cov, err := coveredComponents(sigInputs, label)
	if err != nil {
		return nil, invalid(label, err)
	}
	if !cov.authority && !cov.targetURI {
		return nil, invalid(label, fmt.Errorf("%w: neither @authority nor @target-uri is covered", ErrProfile))
	}
	if err := checkNestedCoverage(sigInputs, label); err != nil {
		return nil, invalid(label, err)
	}
	member, agentKey, keyed, err := signedMember(agent, label, cov)
	if err != nil {
		return nil, invalid(label, err)
	}

	switch {
	case d.Created.After(now.Add(v.opts.ClockSkew)):
		return nil, invalid(label, fmt.Errorf("%w: created %s", ErrNotYetValid, d.Created.UTC()))
	case !d.Expires.After(now.Add(-v.opts.ClockSkew)):
		return nil, invalid(label, fmt.Errorf("%w: expired %s", ErrExpired, d.Expires.UTC()))
	case !d.Expires.After(*d.Created):
		return nil, invalid(label, fmt.Errorf("%w: expires is not after created", ErrProfile))
	case d.Expires.Sub(*d.Created) > v.opts.MaxValidity:
		return nil, invalid(label, fmt.Errorf("%w: %s, limit is %s", ErrValidityTooLong, d.Expires.Sub(*d.Created), v.opts.MaxValidity))
	}

	// Checked before the key is looked up, so such a request fetches nothing.
	if cov.components > maxComponents {
		return nil, invalid(label, fmt.Errorf("%w: %d components covered, limit is %d", ErrProfile, cov.components, maxComponents))
	}

	key, identifier, verr := v.resolveKey(r.Context(), label, keyID, member, now)
	if verr != nil {
		return nil, verr
	}

	if key.newVerifier == nil {
		// Built by hand rather than with NewKey, e.g. by a custom
		// KeyResolver.
		k, err := NewKey(key.JWK)
		if err != nil {
			return nil, unverified(label, fmt.Errorf("%w: %w", ErrKeyUnknown, err))
		}
		key.newVerifier, key.alg = k.newVerifier, k.alg
	}
	newV, alg := key.newVerifier, key.alg
	// The key's own algorithm decides how the signature is checked, so alg
	// is optional, as in Cloudflare's web-bot-auth crate 0.9.0.
	if !slices.Contains(v.opts.Algorithms, alg) {
		return nil, unverified(label, fmt.Errorf("%w: key algorithm %s", ErrUnsupportedAlgorithm, alg))
	}
	if d.Alg != "" && d.Alg != alg {
		return nil, invalid(label, fmt.Errorf("%w: alg %s is not the key's algorithm %s", ErrProfile, d.Alg, alg))
	}

	// httpsign v0.7.1 takes @target-uri from URL.String. For a path sent with a
	// character that URLs must percent-encode, such as a raw #, that is the
	// decoded path encoded again and not the path sent, so /a#b%2Fc would
	// verify with a signature for /a%23b/c. RawPath is empty when encoding the
	// decoded path gives the path sent.
	if cov.signsTargetURI && r.URL.RawPath != "" && r.URL.RawPath != r.URL.EscapedPath() {
		return nil, invalid(label, fmt.Errorf("%w: @target-uri is covered and the path was not sent percent-encoded", ErrBadSignature))
	}

	fields := httpsign.NewFields()
	if cov.authority {
		fields.AddHeader("@authority")
	}
	if cov.targetURI {
		fields.AddHeader("@target-uri")
	}
	switch {
	case member != nil && keyed:
		fields.AddDictHeader("signature-agent", agentKey)
	case member != nil:
		fields.AddHeader("signature-agent")
	}

	cfg := httpsign.NewVerifyConfig().
		SetVerifyCreated(false).
		SetRejectExpired(false).
		SetAllowedTags([]string{TagWebBotAuth}).
		SetKeyID(keyID).
		SetSchemeFromRequest(v.opts.Scheme)

	hv, err := newV(cfg, *fields)
	if err != nil {
		return nil, unverified(label, fmt.Errorf("samesame: can't create verifier: %w", err))
	}
	if err := httpsign.VerifyRequest(label, *hv, r); err != nil {
		return nil, invalid(label, fmt.Errorf("%w: %w", ErrBadSignature, err))
	}

	// Only record nonces of signatures that verified, so a forger cannot
	// burn a legitimate agent's nonce.
	var (
		nonce        string
		nonceChecked bool
	)
	if d.Nonce != nil {
		nonce = *d.Nonce
	}
	switch {
	case nonce == "" && v.opts.RequireNonce:
		return nil, invalid(label, ErrNonceRequired)
	case nonce != "" && v.opts.NonceStore != nil:
		scope := "keyid:" + keyID
		if identifier != nil {
			scope = identifier.String()
		}
		fresh, err := v.opts.NonceStore.CheckAndRecord(r.Context(), scope, nonce, d.Expires.Add(v.opts.ClockSkew))
		if err != nil {
			return nil, unverified(label, fmt.Errorf("%w: %w", ErrNonceStore, err))
		}
		if !fresh {
			return nil, invalid(label, ErrReplay)
		}
		nonceChecked = true
	}

	return &Result{
		Outcome:      OutcomeVerified,
		Label:        label,
		KeyID:        keyID,
		Identifier:   identifier,
		Key:          key.JWK,
		Created:      *d.Created,
		Expires:      *d.Expires,
		Nonce:        nonce,
		NonceChecked: nonceChecked,
	}, nil
}

// resolveKey finds the key for keyID. A key from the covered member's
// directory attributes the request to that directory's identifier. Otherwise
// a static key may verify it, identified only by thumbprint (protocol draft
// Sections 4.3 and 6.10).
func (v *Verifier) resolveKey(ctx context.Context, label, keyID string, member *AgentMember, now time.Time) (Key, *url.URL, *VerifyError) {
	why := fmt.Errorf("%w: no Signature-Agent covered and keyid %q is not a static key", ErrKeyUnknown, keyID)

	switch {
	case member == nil:
	case member.Lookup.URLs == nil:
		why = fmt.Errorf("%w: Signature-Agent member ignored: %w", ErrKeyUnknown, member.Err)
	case v.opts.Resolver == nil:
		why = fmt.Errorf("%w: no resolver for %s", ErrKeyUnknown, member.Value)
	default:
		dir, identifier, err := v.opts.Resolver.Resolve(ctx, member.Lookup)
		if err != nil {
			why = fmt.Errorf("%w: %s: %w", ErrDiscovery, member.Value, err)
			break
		}
		if k, ok := dir.Key(keyID, now); ok {
			return k, identifier, nil
		}
		why = fmt.Errorf("%w: %s has no valid key %q", ErrKeyUnknown, identifier, keyID)
	}

	if k, ok := v.static[keyID]; ok {
		return k, nil, nil
	}
	return Key{}, nil, unverified(label, why)
}
