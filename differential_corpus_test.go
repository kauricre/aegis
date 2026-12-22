package aegis

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/dunglas/httpsfv"
	"github.com/kauricre/aegis/internal/wba"
)

var updateCorpus = flag.Bool("update", false, "rewrite testdata/differential/corpus.json from the generator")

const corpusFile = "testdata/differential/corpus.json"

// corpusCase is one request of corpusFile. Each implementation checks it on its
// own, Aegis through the Caddy handler in TestDifferential and Cloudflare's
// web-bot-auth crate 0.9.0 through the harness that testdata/differential/README.md
// describes.
type corpusCase struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Category string `json:"category"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	// Headers are the field lines in order. A name given twice is a field
	// sent on two lines.
	Headers [][2]string `json:"headers"`
	// Keys are public JWKs, each with the URL that serves it. The crate gets
	// all of them in its keyring.
	Keys []servedKey `json:"keys"`
	// Now is the Unix time at which the request is checked.
	Now int64 `json:"now"`
	// Algorithms are the accepted algorithms, most preferred first. Empty
	// means the default of both implementations, ml-dsa-44 then ed25519.
	Algorithms []string `json:"algorithms,omitempty"`
	// Digest is the hex SHA-256 of the case's JSON without the digest. The
	// harness echoes it, so an answer for an older version of the case is
	// told apart.
	Digest string `json:"digest,omitempty"`
}

type servedKey struct {
	URL string          `json:"url"`
	JWK json.RawMessage `json:"jwk"`
}

// TestDifferentialCorpus checks that corpusFile is what the generator writes,
// so the corpus can be regenerated with go test -run TestDifferentialCorpus
// -update. Ed25519 signatures are deterministic and ML-DSA-44 ones are made
// with SignDeterministic, so the file only changes when a case does.
func TestDifferentialCorpus(t *testing.T) {
	cases := append(cloudflareCorpus(t), aegisCorpus(t)...)
	seen := make(map[string]bool, len(cases))
	for i, c := range cases {
		if seen[c.Name] {
			t.Fatalf("case %q is in the corpus twice", c.Name)
		}
		seen[c.Name] = true
		sum := sha256.Sum256(mustJSON(t, c))
		cases[i].Digest = hex.EncodeToString(sum[:])
	}
	b, err := json.MarshalIndent(cases, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')

	if *updateCorpus {
		writeFile(t, corpusFile, b)
		return
	}
	old, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(old, b) {
		t.Errorf("%s differs from the generator, run go test -run TestDifferentialCorpus -update and regenerate the crate's answers", corpusFile)
	}
}

// cloudflareCorpus returns the signed requests of the vectors in
// testdata/cloudflare as they are in the files. Their keys are served at the
// well-known URL of https://signature-agent.test, without their private
// members and their kid, which is a name and not the thumbprint. Each is checked
// a minute after it was created.
//
// The two RSA-PSS vectors are no RSA coverage. Under the default algorithms
// both implementations refuse them for their alg before any key is used, and
// with rsa-pss-sha512 accepted the crate's default backend still could not
// import the RSA key.
func cloudflareCorpus(t *testing.T) []corpusCase {
	t.Helper()
	const wellKnown = "https://signature-agent.test" + wba.WellKnownPath
	var cases []corpusCase

	var arch []struct {
		Label          string            `json:"label"`
		TargetURL      string            `json:"target_url"`
		SignatureAgent string            `json:"signature_agent"`
		SignatureInput string            `json:"signature_input"`
		Signature      string            `json:"signature"`
		Key            map[string]string `json:"key"`
		CreatedMS      int64             `json:"created_ms"`
	}
	readJSON(t, "testdata/cloudflare/web_bot_auth_architecture_v2.json", &arch)
	for _, v := range arch {
		jwk, alg := publicJWK(t, v.Key)
		c := corpusCase{
			Name:     "Cloudflare architecture_v2 " + alg + " " + v.Label,
			Source:   "cloudflare/web_bot_auth_architecture_v2.json",
			Category: "cloudflare vector",
			Method:   "GET",
			URL:      v.TargetURL,
			Keys:     []servedKey{{wellKnown, jwk}},
			Now:      v.CreatedMS/1000 + 60,
		}
		if v.SignatureAgent != "" {
			c.Headers = append(c.Headers, [2]string{"Signature-Agent", v.SignatureAgent})
		}
		c.Headers = append(c.Headers, [2]string{"Signature-Input", v.SignatureInput}, [2]string{"Signature", v.Signature})
		cases = append(cases, c)
	}

	var dual []struct {
		Name           string `json:"name"`
		TargetURL      string `json:"target_url"`
		SignatureInput string `json:"signature_input"`
		Signature      string `json:"signature"`
		SignatureAgent string `json:"signature_agent"`
		Signatures     []struct {
			Key map[string]string `json:"key"`
		} `json:"signatures"`
		CreatedMS int64 `json:"created_ms"`
	}
	readJSON(t, "testdata/cloudflare/web_bot_auth_dual_signature_v1.json", &dual)
	for _, v := range dual {
		c := corpusCase{
			Name:     "Cloudflare dual_signature_v1 " + v.Name,
			Source:   "cloudflare/web_bot_auth_dual_signature_v1.json",
			Category: "cloudflare vector",
			Method:   "GET",
			URL:      v.TargetURL,
			Now:      v.CreatedMS/1000 + 60,
		}
		for _, s := range v.Signatures {
			jwk, _ := publicJWK(t, s.Key)
			c.Keys = append(c.Keys, servedKey{wellKnown, jwk})
		}
		if v.SignatureAgent != "" {
			c.Headers = append(c.Headers, [2]string{"Signature-Agent", v.SignatureAgent})
		}
		c.Headers = append(c.Headers, [2]string{"Signature-Input", v.SignatureInput}, [2]string{"Signature", v.Signature})
		cases = append(cases, c)
	}
	return cases
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

// publicJWK returns the public members of a vector's key and the name of its
// algorithm.
func publicJWK(t *testing.T, key map[string]string) (json.RawMessage, string) {
	t.Helper()
	var members []string
	var alg string
	switch key["kty"] {
	case "OKP":
		members, alg = []string{"kty", "crv", "x"}, "ed25519"
	case "AKP":
		members, alg = []string{"kty", "alg", "pub"}, "ml-dsa-44"
	case "RSA":
		members, alg = []string{"kty", "n", "e"}, "rsa-pss"
	default:
		t.Fatalf("vector key of type %q", key["kty"])
	}
	pub := make(map[string]string, len(members))
	for _, m := range members {
		pub[m] = key[m]
	}
	return mustJSON(t, pub), alg
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The times of Aegis's own cases. A signature is valid for five minutes and
// checked a minute after it was created.
const (
	diffCreated = 1767225600 // 2026-01-01T00:00:00Z
	diffExpires = diffCreated + 300
	diffNow     = diffCreated + 60
)

const (
	agentOrigin    = "https://agent.example"
	otherOrigin    = "https://other.example"
	agentWellKnown = agentOrigin + wba.WellKnownPath
	otherWellKnown = otherOrigin + wba.WellKnownPath
)

// diffKey is a fixed signing key of the corpus. Its seed is the SHA-256 of a
// name, so the corpus can be regenerated.
type diffKey struct {
	alg  string
	id   string // the JWK thumbprint
	jwk  map[string]string
	sign func(base []byte) []byte
}

func ed25519DiffKey(seed []byte) diffKey {
	priv := ed25519.NewKeyFromSeed(seed)
	jwk := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}
	return diffKey{
		alg:  wba.AlgEd25519,
		id:   thumbprint(`{"crv":"Ed25519","kty":"OKP","x":"` + jwk["x"] + `"}`),
		jwk:  jwk,
		sign: func(base []byte) []byte { return ed25519.Sign(priv, base) },
	}
}

func mldsaDiffKey(t *testing.T, seed []byte) diffKey {
	t.Helper()
	priv, err := mldsa.NewPrivateKey(mldsa.MLDSA44(), seed)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{"kty": "AKP", "alg": "ML-DSA-44", "pub": base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())}
	return diffKey{
		alg: wba.AlgMLDSA44,
		id:  thumbprint(`{"alg":"ML-DSA-44","kty":"AKP","pub":"` + jwk["pub"] + `"}`),
		jwk: jwk,
		sign: func(base []byte) []byte {
			sig, err := priv.SignDeterministic(base, nil)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		},
	}
}

func thumbprint(preimage string) string {
	sum := sha256.Sum256([]byte(preimage))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func seedOf(name string) []byte {
	sum := sha256.Sum256([]byte(name))
	return sum[:]
}

// sigSpec is one signature of a case.
type sigSpec struct {
	label      string
	components string // the items of the inner list
	key        diffKey
	alg        string // the alg parameter, none when empty
	// params, when set, replaces the parameters that build writes.
	params string
	tag    string // web-bot-auth when empty
	// dummy leaves the signature unsigned, for a request that cannot be
	// signed, such as one covering a component it does not have.
	dummy  bool
	tamper bool
}

// caseSpec is one of Aegis's own cases, signed by build.
type caseSpec struct {
	name, category   string
	method, url      string   // GET https://example.com/resource when empty
	agent            []string // the Signature-Agent field lines
	extra            [][2]string
	sigs             []sigSpec
	keys             []servedKey
	created, expires int64 // diffCreated and diffExpires when zero
	now              int64 // diffNow when zero
	algorithms       []string
	// edit, when set, changes the header lines after the signatures are made.
	edit func(h [][2]string) [][2]string
}

// build signs the signatures of s in order, so a signature can cover one made
// before it, and returns the request.
func build(t *testing.T, s caseSpec) corpusCase {
	t.Helper()
	c := corpusCase{
		Name:       s.name,
		Source:     "aegis",
		Category:   s.category,
		Method:     cmp.Or(s.method, "GET"),
		URL:        cmp.Or(s.url, "https://example.com/resource"),
		Keys:       s.keys,
		Now:        cmp.Or(s.now, diffNow),
		Algorithms: s.algorithms,
	}
	created, expires := cmp.Or(s.created, diffCreated), cmp.Or(s.expires, diffExpires)

	var inputs, sigs []string
	for _, sig := range s.sigs {
		params := sig.params
		if params == "" {
			params = fmt.Sprintf(";created=%d;expires=%d;keyid=%q", created, expires, sig.key.id)
			if sig.alg != "" {
				params += fmt.Sprintf(";alg=%q", sig.alg)
			}
			nonce := sha256.Sum256([]byte(s.name + "/" + sig.label))
			params += fmt.Sprintf(";nonce=%q;tag=%q", hex.EncodeToString(nonce[:8]), cmp.Or(sig.tag, wba.TagWebBotAuth))
		}
		inputs = append(inputs, sig.label+"=("+sig.components+")"+params)
	}
	for _, line := range s.agent {
		c.Headers = append(c.Headers, [2]string{"Signature-Agent", line})
	}
	c.Headers = append(c.Headers, s.extra...)
	c.Headers = append(c.Headers, [2]string{"Signature-Input", strings.Join(inputs, ", ")})

	for _, sig := range s.sigs {
		value := []byte("dummy")
		if !sig.dummy {
			signed := slices.Concat(c.Headers, [][2]string{{"Signature", strings.Join(sigs, ", ")}})
			base, err := signatureBase(c.Method, c.URL, signed, sig.label)
			if err != nil {
				t.Fatalf("%s: %v", s.name, err)
			}
			value = sig.key.sign([]byte(base))
		}
		if sig.tamper {
			value[0] ^= 1
		}
		sigs = append(sigs, sig.label+"=:"+base64.StdEncoding.EncodeToString(value)+":")
	}
	c.Headers = append(c.Headers, [2]string{"Signature", strings.Join(sigs, ", ")})

	if s.edit != nil {
		c.Headers = s.edit(c.Headers)
	}
	return c
}

// signatureBase returns the RFC 9421 signature base of the signature labelled
// label, for the components the corpus uses. A Boolean parameter that is
// false is ignored, as both implementations do.
func signatureBase(method, rawURL string, headers [][2]string, label string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	inputs, err := httpsfv.UnmarshalDictionary(fieldLines(headers, "Signature-Input"))
	if err != nil {
		return "", err
	}
	m, _ := inputs.Get(label)
	list, ok := m.(httpsfv.InnerList)
	if !ok {
		return "", fmt.Errorf("no inner list for %s", label)
	}

	var b strings.Builder
	for _, item := range list.Items {
		name, _ := item.Value.(string)
		var key string
		keyed := false
		for _, n := range item.Params.Names() {
			v, _ := item.Params.Get(n)
			switch {
			case v == false:
			case n == "key" && !strings.HasPrefix(name, "@"):
				if key, keyed = v.(string); !keyed {
					return "", fmt.Errorf("%s: key is not a String", name)
				}
			default:
				return "", fmt.Errorf("%s: parameter %s", name, n)
			}
		}

		var value string
		switch name {
		case "@method":
			value = method
		case "@authority":
			value = strings.ToLower(u.Host)
		case "@path":
			value = u.EscapedPath()
		case "@target-uri":
			value = u.String()
		default:
			lines := fieldLines(headers, name)
			switch {
			case strings.HasPrefix(name, "@") || len(lines) == 0:
				return "", fmt.Errorf("no value for %s", name)
			case keyed:
				d, err := httpsfv.UnmarshalDictionary(lines)
				if err != nil {
					return "", fmt.Errorf("%s: %w", name, err)
				}
				member, ok := d.Get(key)
				if !ok {
					return "", fmt.Errorf("%s has no member %s", name, key)
				}
				if value, err = httpsfv.Marshal(httpsfv.List{member}); err != nil {
					return "", err
				}
			default:
				for i := range lines {
					lines[i] = strings.TrimSpace(lines[i])
				}
				value = strings.Join(lines, ", ")
			}
		}
		id, err := httpsfv.Marshal(item)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s: %s\n", id, value)
	}
	params, err := httpsfv.Marshal(httpsfv.List{list})
	if err != nil {
		return "", err
	}
	b.WriteString(`"@signature-params": ` + params)
	return b.String(), nil
}

func fieldLines(headers [][2]string, name string) []string {
	var lines []string
	for _, h := range headers {
		if strings.EqualFold(h[0], name) {
			lines = append(lines, h[1])
		}
	}
	return lines
}

// served returns key, without private members, served at each of urls.
func served(t *testing.T, key diffKey, urls ...string) []servedKey {
	t.Helper()
	var keys []servedKey
	for _, u := range urls {
		keys = append(keys, servedKey{u, mustJSON(t, key.jwk)})
	}
	return keys
}

// aegisCorpus returns Aegis's own cases, one or more for each rule the earlier
// tasks of the parity work changed.
func aegisCorpus(t *testing.T) []corpusCase {
	t.Helper()
	ed := ed25519DiffKey(seedOf("aegis differential ed25519 A"))
	edB := ed25519DiffKey(seedOf("aegis differential ed25519 B"))
	ml := mldsaDiffKey(t, seedOf("aegis differential ml-dsa-44 A"))
	// test-key-ed25519 of RFC 9421 Appendix B.1.4, a published test key.
	rfcSeed, err := base64.RawURLEncoding.DecodeString("n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU")
	if err != nil {
		t.Fatal(err)
	}
	rfc := ed25519DiffKey(rfcSeed)

	const (
		keyed  = `"@authority" "signature-agent";key="agent"`
		member = `agent="https://agent.example"`
	)
	one := func(components string) []sigSpec {
		return []sigSpec{{label: "sig1", components: components, key: ed, alg: wba.AlgEd25519}}
	}
	signedBy := func(k diffKey) []sigSpec {
		return []sigSpec{{label: "sig1", components: keyed, key: k, alg: k.alg}}
	}
	atAgent := served(t, ed, agentWellKnown)
	withKid := func(kid string) []servedKey {
		jwk := map[string]string{"kid": kid}
		for k, v := range ed.jwk {
			jwk[k] = v
		}
		return []servedKey{{agentWellKnown, mustJSON(t, jwk)}, {agentOrigin + "/jwks.json", mustJSON(t, jwk)}}
	}
	addLine := func(name, line string) func([][2]string) [][2]string {
		return func(h [][2]string) [][2]string { return append(h, [2]string{name, line}) }
	}
	other := func(params string) sigSpec {
		return sigSpec{label: "other", components: `"@authority"`, params: params, dummy: true}
	}

	specs := []caseSpec{
		// Signature-Agent forms.
		{name: "keyed dictionary member", category: "signature-agent", agent: []string{member}, sigs: one(keyed), keys: atAgent},
		{name: "dictionary member covered bare", category: "signature-agent", agent: []string{member}, sigs: one(`"@authority" "signature-agent"`), keys: atAgent},
		{name: "two dictionary members covered bare", category: "signature-agent", agent: []string{member + `, other="https://other.example"`}, sigs: one(`"@authority" "signature-agent"`), keys: atAgent},
		{name: "legacy string covered bare", category: "signature-agent", agent: []string{`"https://agent.example"`}, sigs: one(`"@authority" "signature-agent"`), keys: atAgent},
		{name: "legacy string covered with a key", category: "signature-agent", agent: []string{`"https://agent.example"`}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519, dummy: true}}, keys: atAgent},
		{name: "legacy string on two lines covered bare", category: "signature-agent", agent: []string{`"https://agent.example"`, `"https://other.example"`}, sigs: one(`"@authority" "signature-agent"`), keys: atAgent},
		{name: "member with a path", category: "signature-agent", agent: []string{`agent="https://agent.example/jwks.json"`}, sigs: one(keyed), keys: served(t, ed, agentOrigin+"/jwks.json")},
		{name: "member that is the well-known URL", category: "signature-agent", agent: []string{`agent="https://agent.example/.well-known/http-message-signatures-directory"`}, sigs: one(keyed), keys: atAgent},
		{name: "member with a query", category: "signature-agent", agent: []string{`agent="https://agent.example/jwks.json?v=1"`}, sigs: one(keyed), keys: served(t, ed, agentOrigin+"/jwks.json?v=1")},
		{name: "origin without a well-known key directory", category: "signature-agent", agent: []string{member}, sigs: one(keyed), keys: served(t, ed, agentOrigin+"/")},
		{name: "member with type=cimd", category: "signature-agent", agent: []string{`agent="https://agent.example/card";type=cimd`}, sigs: one(keyed), keys: append(served(t, ed, agentOrigin+"/card"), atAgent...)},
		{name: "member with another parameter", category: "signature-agent", agent: []string{member + `;v=1`}, sigs: one(keyed), keys: atAgent},
		{name: "covered member missing from the header", category: "signature-agent", agent: []string{`other="https://agent.example"`}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519, dummy: true}}, keys: atAgent},
		{name: "member that is not https", category: "signature-agent", agent: []string{`agent="http://agent.example"`}, sigs: one(keyed), keys: atAgent},
		{name: "member with userinfo", category: "signature-agent", agent: []string{`agent="https://user@agent.example"`}, sigs: one(keyed), keys: atAgent},
		{name: "member with a fragment", category: "signature-agent", agent: []string{`agent="https://agent.example#f"`}, sigs: one(keyed), keys: atAgent},
		{name: "Signature-Agent not covered", category: "signature-agent", agent: []string{member}, sigs: one(`"@authority"`), keys: atAgent},
		{name: "signature-agent covered with key=?1", category: "signature-agent", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: `"@authority" "signature-agent";key=?1`, key: ed, alg: wba.AlgEd25519, dummy: true}}, keys: atAgent},
		{name: "signature-agent covered with key and tr", category: "signature-agent", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: `"@authority" "signature-agent";key="agent";tr`, key: ed, alg: wba.AlgEd25519, dummy: true}}, keys: atAgent},
		{name: "legacy and dictionary lines mixed", category: "signature-agent", agent: []string{`"https://agent.example"`, member}, sigs: one(`"@authority" "signature-agent"`), keys: atAgent},
		{name: "later member replaces an earlier one", category: "signature-agent", agent: []string{`agent="https://old.example"`, member}, sigs: one(keyed), keys: atAgent},
		{name: "two members covered, the label's wins", category: "signature-agent", agent: []string{`sig1="https://agent.example", other="https://other.example"`}, sigs: one(`"@authority" "signature-agent";key="sig1" "signature-agent";key="other"`), keys: atAgent},
		{name: "two members covered, neither the label", category: "signature-agent", agent: []string{member + `, other="https://other.example"`}, sigs: one(`"@authority" "signature-agent";key="agent" "signature-agent";key="other"`), keys: atAgent},
		{name: "no Signature-Agent", category: "signature-agent", sigs: one(`"@authority"`), keys: atAgent},
		{name: "key served for another agent", category: "signature-agent", agent: []string{member}, sigs: one(keyed), keys: served(t, ed, otherWellKnown)},
		{name: "kid that is not the thumbprint at the well-known URL", category: "signature-agent", agent: []string{member}, sigs: one(keyed), keys: withKid("agent-key-1")},
		{name: "kid that is not the thumbprint at another URL", category: "signature-agent", agent: []string{`agent="https://agent.example/jwks.json"`}, sigs: one(keyed), keys: withKid("agent-key-1")},

		// Repeated labels.
		{name: "label repeated in Signature-Input on one line", category: "repeated label", agent: []string{member}, sigs: one(keyed), keys: atAgent,
			edit: func(h [][2]string) [][2]string {
				for i := range h {
					if h[i][0] == "Signature-Input" {
						h[i][1] = h[i][1] + ", " + h[i][1]
					}
				}
				return h
			}},
		{name: "label repeated in Signature on two lines", category: "repeated label", agent: []string{member}, sigs: one(keyed), keys: atAgent,
			edit: addLine("Signature", "sig1=:"+base64.StdEncoding.EncodeToString([]byte("dummy"))+":")},
		{name: "label of another signature repeated", category: "repeated label", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, other(`;tag="other"`)}, keys: atAgent,
			edit: addLine("Signature-Input", `other=("@authority");tag="other"`)},

		// Duplicate covered components.
		{name: "@authority covered twice", category: "duplicate component", agent: []string{member}, sigs: one(`"@authority" "@authority" "signature-agent";key="agent"`), keys: atAgent},
		{name: "content-type covered as Content-Type and content-type", category: "duplicate component", agent: []string{member}, extra: [][2]string{{"Content-Type", "text/plain"}}, sigs: one(keyed + ` "content-type" "Content-Type"`), keys: atAgent},
		{name: "@authority covered twice, once with req=?0", category: "duplicate component", agent: []string{member}, sigs: one(keyed + ` "@authority";req=?0`), keys: atAgent},
		{name: "component covered twice by a signature not selected", category: "duplicate component", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed + ` "@authority"`, key: ed, alg: wba.AlgRSAPSSSHA512, dummy: true}}, keys: atAgent},

		// Selection of one signature.
		{name: "ML-DSA-44 and Ed25519, default algorithms", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ml, alg: wba.AlgMLDSA44}}, keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "ML-DSA-44 and Ed25519, only ed25519 accepted", category: "selection", agent: []string{member}, algorithms: []string{wba.AlgEd25519},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ml, alg: wba.AlgMLDSA44, tamper: true}}, keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "bad ML-DSA-44 beside a good Ed25519", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ml, alg: wba.AlgMLDSA44, tamper: true}}, keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "bad ML-DSA-44 beside a good Ed25519, ed25519 preferred", category: "selection", agent: []string{member}, algorithms: []string{wba.AlgEd25519, wba.AlgMLDSA44},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ml, alg: wba.AlgMLDSA44, tamper: true}}, keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "two Ed25519 signatures", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ed, alg: wba.AlgEd25519}}, keys: atAgent},
		{name: "one signature with alg and one without", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: ml}}, keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "Ed25519 beside an alg not accepted", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig2", components: keyed, key: edB, alg: wba.AlgRSAPSSSHA512, dummy: true}}, keys: atAgent},
		{name: "lone alg not accepted", category: "selection", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgRSAPSSSHA512}}, keys: atAgent},
		{name: "lone unknown alg", category: "selection", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: "foo"}}, keys: atAgent},
		{name: "tie below the preferred alg", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ml, alg: wba.AlgMLDSA44}, {label: "sig2", components: keyed, key: ed, alg: wba.AlgEd25519}, {label: "sig3", components: keyed, key: ed, alg: wba.AlgEd25519}},
			keys: append(served(t, ed, agentWellKnown), served(t, ml, agentWellKnown)...)},
		{name: "alg not a String on a signature that is not web-bot-auth", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, other(`;alg=1;tag="other"`)}, keys: atAgent},
		{name: "keyid not a String on a signature that is not web-bot-auth", category: "selection", agent: []string{member},
			sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519}, other(`;keyid=1;tag="other"`)}, keys: atAgent},
		{name: "Signature-Input member that is not an inner list", category: "selection", agent: []string{member}, sigs: one(keyed), keys: atAgent,
			edit: func(h [][2]string) [][2]string {
				h = addLine("Signature-Input", "other=1")(h)
				return addLine("Signature", "other=:"+base64.StdEncoding.EncodeToString([]byte("dummy"))+":")(h)
			}},
		{name: "signature that is not web-bot-auth without a Signature member", category: "selection", agent: []string{member}, sigs: one(keyed), keys: atAgent,
			edit: addLine("Signature-Input", `other=("@authority");tag="other"`)},
		{name: "alg not a String", category: "selection", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, dummy: true,
			params: fmt.Sprintf(`;created=%d;expires=%d;keyid=%q;alg=1;tag="web-bot-auth"`, diffCreated, diffExpires, ed.id)}}, keys: atAgent},
		{name: "no web-bot-auth tag", category: "selection", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519, tag: "other"}}, keys: atAgent},
		{name: "alg that is not the key's", category: "selection", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgMLDSA44}}, keys: atAgent},

		// Coverage rules.
		{name: "@target-uri covered", category: "coverage", agent: []string{member}, sigs: one(`"@target-uri" "signature-agent";key="agent"`), keys: atAgent},
		{name: "neither @authority nor @target-uri covered", category: "coverage", agent: []string{member}, sigs: one(`"@method" "signature-agent";key="agent"`), keys: atAgent},
		{name: "only @authority;req covered", category: "coverage", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: `"@authority";req "signature-agent";key="agent"`, key: ed, alg: wba.AlgEd25519, dummy: true}}, keys: atAgent},
		{name: "nested signature covered in full", category: "coverage", agent: []string{member},
			sigs: []sigSpec{nestedInner(edB), {label: "sig1", components: keyed + ` "@path" "signature";key="inner" "signature-input";key="inner"`, key: ed, alg: wba.AlgEd25519}}, keys: atAgent},
		{name: "nested signature without its Signature-Input member", category: "coverage", agent: []string{member},
			sigs: []sigSpec{nestedInner(edB), {label: "sig1", components: keyed + ` "@path" "signature";key="inner"`, key: ed, alg: wba.AlgEd25519}}, keys: atAgent},
		{name: "nested signature with a component not covered", category: "coverage", agent: []string{member},
			sigs: []sigSpec{nestedInner(edB), {label: "sig1", components: keyed + ` "signature";key="inner" "signature-input";key="inner"`, key: ed, alg: wba.AlgEd25519}}, keys: atAgent},
		{name: "nested signature with req=?0 beside key", category: "coverage", agent: []string{member},
			sigs: []sigSpec{nestedInner(edB), {label: "sig1", components: keyed + ` "signature";key="inner";req=?0`, key: ed, alg: wba.AlgEd25519}}, keys: atAgent},
		{name: "no keyid", category: "coverage", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed,
			params: fmt.Sprintf(`;created=%d;expires=%d;alg="ed25519";tag="web-bot-auth"`, diffCreated, diffExpires)}}, keys: atAgent},
		{name: "no expires", category: "coverage", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed,
			params: fmt.Sprintf(`;created=%d;keyid=%q;alg="ed25519";tag="web-bot-auth"`, diffCreated, ed.id)}}, keys: atAgent},

		// Time window.
		{name: "checked at created", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, now: diffCreated},
		{name: "checked 30 seconds before created", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, now: diffCreated - 30},
		{name: "checked a second before expires", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, now: diffExpires - 1},
		{name: "checked at expires", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, now: diffExpires},
		{name: "checked 30 seconds after expires", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, now: diffExpires + 30},
		{name: "valid for two days", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, expires: diffCreated + 2*86400},
		{name: "expires before created", category: "time window", agent: []string{member}, sigs: one(keyed), keys: atAgent, expires: diffCreated - 60, now: diffCreated - 30},
		{name: "created not an Integer", category: "time window", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed,
			params: fmt.Sprintf(`;created="%d";expires=%d;keyid=%q;alg="ed25519";tag="web-bot-auth"`, diffCreated, diffExpires, ed.id)}}, keys: atAgent},

		// Optional alg.
		{name: "Ed25519 without alg", category: "missing alg", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed}}, keys: atAgent},
		{name: "ML-DSA-44 without alg", category: "missing alg", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ml}}, keys: served(t, ml, agentWellKnown)},
		{name: "without alg, the key's algorithm not accepted", category: "missing alg", agent: []string{member}, algorithms: []string{wba.AlgMLDSA44}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed}}, keys: atAgent},

		// Signature and key.
		{name: "ML-DSA-44 signature", category: "signature", agent: []string{member}, sigs: signedBy(ml), keys: served(t, ml, agentWellKnown)},
		{name: "tampered signature", category: "signature", agent: []string{member}, sigs: []sigSpec{{label: "sig1", components: keyed, key: ed, alg: wba.AlgEd25519, tamper: true}}, keys: atAgent},
		{name: "keyid not in the key directory", category: "signature", agent: []string{member}, sigs: signedBy(edB), keys: atAgent},

		// Rules only the default settings apply.
		{name: "published test key", category: "default settings", agent: []string{member}, sigs: signedBy(rfc), keys: served(t, rfc, agentWellKnown)},
		{name: "plain HTTP", category: "default settings", url: "http://example.com/resource", agent: []string{member}, sigs: one(keyed), keys: atAgent},
	}

	var cases []corpusCase
	for _, s := range specs {
		cases = append(cases, build(t, s))
	}
	// The first case sent again, with the same nonce.
	replay := cases[0]
	replay.Name, replay.Category = "keyed dictionary member, sent again", "default settings"
	return append(cases, replay)
}

// nestedInner is the signature that the nested coverage cases cover. It is not
// a web-bot-auth signature, so it is never selected.
func nestedInner(k diffKey) sigSpec {
	return sigSpec{label: "inner", components: `"@authority" "@path"`, key: k, tag: "other"}
}
