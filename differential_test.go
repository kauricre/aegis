package aegis

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kauricre/aegis/internal/wba"
)

const crateFile = "testdata/differential/crate-0.9.0.json"

// crateDifferences are the cases of corpusFile where Aegis, with the
// crate-like settings of runCorpus, and Cloudflare's web-bot-auth crate 0.9.0
// disagree on whether the request verifies, each with the reason.
var crateDifferences = map[string]string{
	"Cloudflare architecture_v2 ed25519 sig1":        noSignatureAgent,
	"Cloudflare architecture_v2 ml-dsa-44 sig1":      noSignatureAgent,
	"Cloudflare dual_signature_v1 ed25519-ml-dsa-44": noSignatureAgent,
	"no Signature-Agent":                             noSignatureAgent,

	"two dictionary members covered bare":                  "The bare signature-agent component covers both members, the crate returns both URLs to its caller, and Aegis does not attribute a request to one of several key directories.",
	"legacy string on two lines covered bare":              "The bare signature-agent component covers both legacy lines, the crate returns both URLs to its caller, and Aegis does not attribute a request to one of several key directories.",
	"member with type=cimd":                                "Aegis skips a member that carries parameters, type=cimd included, and the crate resolves type=cimd as a Client ID Metadata Document URL.",
	"member with userinfo":                                 "Aegis ignores a member with userinfo, which Cloudflare's own fetchers also refuse, and the crate leaves the URL to its caller.",
	"member with a fragment":                               "Aegis ignores a member with a fragment, which Cloudflare's own fetchers also refuse, and the crate leaves the URL to its caller.",
	"key served for another agent":                         "Aegis looks a key up only at the URL of the member the signature covers, as draft Section 5.4 keys lookup on the URL and the key, and the crate finds it in a keyring its caller filled.",
	"kid that is not the thumbprint at the well-known URL": "Aegis drops a key whose kid at the well-known URL is not its thumbprint, as draft Section 5.5 requires, and the crate's keyring never reads kid.",

	"alg not a String on a signature that is not web-bot-auth":      "httpsign rejects a non-String alg in every signature before Aegis selects one, and the crate reads alg only in web-bot-auth signatures.",
	"keyid not a String on a signature that is not web-bot-auth":    "httpsign rejects a non-String keyid in every signature before Aegis selects one, and the crate reads keyid only in the signature it selects.",
	"Signature-Input member that is not an inner list":              "httpsign rejects a Signature-Input member that is not an inner list before Aegis selects a signature, and the crate skips such a member.",
	"signature that is not web-bot-auth without a Signature member": "httpsign rejects a Signature-Input member without its Signature member before Aegis selects a signature, and the crate looks up only the selected signature.",
}

const noSignatureAgent = "The request has no Signature-Agent, the crate verifies with whatever keys its caller put in the keyring, and the Caddy handler takes no keys out of band, so Aegis has none."

// defaultDifferences are the cases of corpusFile where Aegis with its default
// settings and Aegis with the crate-like settings disagree on whether the
// request verifies, each with the reason code of the run that does not verify
// it and why.
var defaultDifferences = map[string]defaultDifference{
	"Cloudflare architecture_v2 ed25519 sig2":                        {"validity_too_long", longerThanMaxValidity},
	"Cloudflare architecture_v2 ml-dsa-44 sig2":                      {"validity_too_long", longerThanMaxValidity},
	"Cloudflare dual_signature_v1 ed25519-ml-dsa-44-signature-agent": {"validity_too_long", longerThanMaxValidity},
	"valid for two days":                                             {"validity_too_long", longerThanMaxValidity},

	"checked 30 seconds before created": {"not_yet_valid", "The default clock_skew of one minute accepts a created up to a minute ahead, and the crate accepts none."},
	"checked at expires":                {"expired", afterExpires},
	"checked 30 seconds after expires":  {"expired", afterExpires},

	"published test key":                  {"key_unknown", "By default Aegis drops the published test keys from a key directory, as draft Section 6.8 recommends, and the crate accepts any key."},
	"plain HTTP":                          {"insecure_transport", "By default Aegis refuses signatures sent over plain HTTP, as draft Section 6.1 recommends, and the crate does not see the transport."},
	"keyed dictionary member, sent again": {"replay", "By default Aegis remembers nonces and refuses one it has seen, and the crate keeps no nonces."},
}

const (
	longerThanMaxValidity = "The default max_validity is 24 hours, the signature is valid for longer, and the crate has no maximum."
	afterExpires          = "The default clock_skew of one minute accepts a signature up to a minute after its expires, and the crate accepts none."
)

// defaultDifference is one entry of defaultDifferences.
type defaultDifference struct {
	code string // the reason code of the run that does not verify the case
	why  string
}

// crateResult is one line of crateFile.
type crateResult struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Pass   bool   `json:"pass"`
	Error  string `json:"error"`
}

// TestDifferential checks every request of corpusFile with Aegis twice and
// compares the answers with those of Cloudflare's web-bot-auth crate 0.9.0 in
// crateFile. Every difference must be explained by crateDifferences or
// defaultDifferences, and every entry of both must still explain one.
func TestDifferential(t *testing.T) {
	var cases []corpusCase
	readJSON(t, corpusFile, &cases)
	crate := readCrateResults(t, cases)

	var crateLike, defaults map[string]string
	t.Run("crate-like settings", func(t *testing.T) { crateLike = runCorpus(t, cases, true) })
	t.Run("default settings", func(t *testing.T) { defaults = runCorpus(t, cases, false) })
	if t.Failed() {
		return
	}

	var agree, differ, defaultDiffer int
	for _, c := range cases {
		want := crate[c.Name]
		like, def := crateLike[c.Name], defaults[c.Name]
		reason, listed := crateDifferences[c.Name]
		switch {
		case verified(like) != want.Pass && !listed:
			t.Errorf("%s: Aegis gives %q and the crate %s, and crateDifferences does not list it", c.Name, like, crateAnswer(want))
		case verified(like) == want.Pass && listed:
			t.Errorf("%s: crateDifferences lists it (%s), but Aegis gives %q and the crate %s", c.Name, reason, like, crateAnswer(want))
		case verified(like) == want.Pass:
			agree++
		default:
			differ++
			t.Logf("%s: Aegis gives %q and the crate %s", c.Name, like, crateAnswer(want))
		}

		d, listedDefault := defaultDifferences[c.Name]
		if verified(def) != verified(like) {
			defaultDiffer++
			// The reason is that of the run that does not verify.
			code := reasonPart(def)
			if verified(def) {
				code = reasonPart(like)
			}
			t.Logf("%s: default settings give %q and crate-like settings %q", c.Name, def, like)
			switch {
			case !listedDefault:
				t.Errorf("%s: default settings give %q and crate-like settings %q, and defaultDifferences does not list it", c.Name, def, like)
			case code != d.code:
				t.Errorf("%s: default settings give %q and crate-like settings %q, and defaultDifferences expects %s (%s)", c.Name, def, like, d.code, d.why)
			}
		} else if listedDefault {
			t.Errorf("%s: defaultDifferences lists it (%s), but default settings give %q and crate-like settings %q", c.Name, d.why, def, like)
		}
	}
	for name, reason := range crateDifferences {
		if _, ok := crate[name]; !ok {
			t.Errorf("crateDifferences lists %q (%s), which is not in the corpus", name, reason)
		}
	}
	for name, d := range defaultDifferences {
		if _, ok := crate[name]; !ok {
			t.Errorf("defaultDifferences lists %q (%s), which is not in the corpus", name, d.why)
		}
	}
	t.Logf("%d cases: %d agree with the crate and %d differ, %d differ between default and crate-like settings", len(cases), agree, differ, defaultDiffer)
}

func verified(answer string) bool { return strings.HasPrefix(answer, "verified ") }

func reasonPart(answer string) string {
	_, reason, _ := strings.Cut(answer, " ")
	return reason
}

func crateAnswer(r crateResult) string {
	if r.Pass {
		return "passes"
	}
	return "fails with " + r.Error
}

// readCrateResults reads crateFile, which must answer each case of cases
// once, as the case is now, and nothing else.
func readCrateResults(t *testing.T, cases []corpusCase) map[string]crateResult {
	t.Helper()
	f, err := os.Open(crateFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	results := make(map[string]crateResult)
	lines := bufio.NewScanner(f)
	for lines.Scan() {
		var r crateResult
		if err := json.Unmarshal(lines.Bytes(), &r); err != nil {
			t.Fatalf("%s: %v", crateFile, err)
		}
		if _, ok := results[r.Name]; ok {
			t.Fatalf("%s answers %q twice", crateFile, r.Name)
		}
		results[r.Name] = r
	}
	if err := lines.Err(); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		r, ok := results[c.Name]
		if !ok {
			t.Fatalf("%s does not answer %q, regenerate it", crateFile, c.Name)
		}
		if r.Digest != c.Digest {
			t.Fatalf("%s answers %q as it was before the case changed, regenerate it", crateFile, c.Name)
		}
	}
	if len(results) != len(cases) {
		t.Fatalf("%s answers %d cases and the corpus has %d, regenerate it", crateFile, len(results), len(cases))
	}
	return results
}

// runCorpus sends every case through the Caddy handler and returns its
// "outcome reason" by case name. Each case is checked at its own time, with
// the scheme of its URL, and with a new key cache whose key directories are
// those of the case, served by one local HTTPS server per host.
//
// With crateLike, the settings that the crate has no counterpart for are set
// so that they cannot change an answer. Published test keys are accepted,
// plain HTTP is accepted, there are no nonce checks, and max_validity is the
// longest Duration. The crate has no clock skew, and wba replaces a zero
// skew with its default, so the skew is one nanosecond and the clock runs one
// nanosecond ahead of the case's time. A signature is then expired from the
// instant its expires names, as in the crate. It is not yet valid while
// created is more than two nanoseconds ahead, which for whole seconds is the
// crate's rule that created is ahead at all.
func runCorpus(t *testing.T, cases []corpusCase, crateLike bool) map[string]string {
	t.Helper()
	var current atomic.Pointer[corpusCase]

	hosts := make(map[string]string)
	keyServer := func(host string) string {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var set struct {
				Keys []json.RawMessage `json:"keys"`
			}
			for _, k := range current.Load().Keys {
				u, err := url.Parse(k.URL)
				if err != nil {
					t.Error(err)
					return
				}
				if u.Host == host && cmpPath(u) == cmpPath(r.URL) {
					set.Keys = append(set.Keys, k.JWK)
				}
			}
			// Each case gets a new fetcher, so a connection left open would
			// only stay idle until the test ends.
			w.Header().Set("Connection", "close")
			if set.Keys == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", wba.MediaTypeDirectory)
			_ = json.NewEncoder(w).Encode(set)
		}))
		t.Cleanup(srv.Close)
		return srv.Listener.Addr().String()
	}
	for _, c := range cases {
		for _, k := range c.Keys {
			u, err := url.Parse(k.URL)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := hosts[u.Host]; !ok {
				hosts[u.Host] = keyServer(u.Host)
			}
		}
	}
	keys := &localKeys{hosts: hosts, elsewhere: keyServer("")}

	directives := func(algorithms []string) string {
		var settings string
		if algorithms != nil {
			settings = "algorithms " + strings.Join(algorithms, " ")
		}
		return `
	web_bot_auth {
		` + settings + `
	}
	respond "{web_bot_auth.outcome} {web_bot_auth.reason}"`
	}
	s := serveSite(t, "https", "", directives(nil))

	// The hooks reach the verifier's clock, its source of keys and its
	// view of the scheme, and the key cache's trust in the local servers,
	// none of which config reaches.
	_, pool := localTLS()
	tweakFetcher = func(o *wba.FetcherOptions) {
		o.AllowPrivateAddresses = true
		o.TLSConfig = &tls.Config{RootCAs: pool}
		o.Directory.AllowTestKeys = crateLike
		keys.opts = *o
	}
	tweakVerifier = func(o *wba.VerifierOptions) {
		o.Now = func() time.Time { return time.Unix(current.Load().Now, 0) }
		o.Resolver = keys
		o.Scheme = func(*http.Request) string {
			u, _ := url.Parse(current.Load().URL)
			return u.Scheme
		}
		if crateLike {
			o.MaxValidity = math.MaxInt64
			o.ClockSkew = time.Nanosecond
			o.Now = func() time.Time { return time.Unix(current.Load().Now, 1) }
			o.AllowInsecure = true
			o.NonceStore = nil
		} else {
			o.NonceStore = caseClockNonces{o.NonceStore, o.Now}
		}
	}
	t.Cleanup(func() { tweakVerifier = nil })

	answers := make(map[string]string, len(cases))
	var loaded []string
	for i, c := range cases {
		if i == 0 || !slices.Equal(c.Algorithms, loaded) {
			s.load(t, directives(c.Algorithms))
			loaded = c.Algorithms
		}
		current.Store(&cases[i])
		keys.fetcher.Store(wba.NewFetcher(keys.opts))

		u, err := url.Parse(c.URL)
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequest(c.Method, s.url+u.RequestURI(), nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Host = u.Host
		for _, h := range c.Headers {
			r.Header.Add(h[0], h[1])
		}
		answers[c.Name] = s.send(t, r)
	}
	return answers
}

// caseClockNonces is a nonce store that keeps each nonce for as long, by
// the store's own clock, as it would at the case's time. The store forgets a
// nonce once the real time passes its deadline, and the corpus's deadlines are
// in the past.
type caseClockNonces struct {
	store wba.NonceStore
	now   func() time.Time
}

func (s caseClockNonces) CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error) {
	return s.store.CheckAndRecord(ctx, scope, nonce, until.Add(time.Since(s.now())))
}

// cmpPath returns the path and query of u, with an empty path as /.
func cmpPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return p + "?" + u.RawQuery
}

// localKeys is a wba.KeyResolver that fetches each key directory with wba's
// fetcher from the local server of its host, and gives the identifier its
// host back. A host without keys in the corpus answers 404.
type localKeys struct {
	hosts     map[string]string // the address of the server of each host
	elsewhere string            // the address of the server of other hosts
	opts      wba.FetcherOptions
	fetcher   atomic.Pointer[wba.Fetcher]
}

func (l *localKeys) Resolve(ctx context.Context, where wba.Lookup) (*wba.Directory, *url.URL, error) {
	local := wba.Lookup{URLs: make([]*url.URL, len(where.URLs))}
	hostOf := make(map[string]string)
	for i, u := range where.URLs {
		addr, ok := l.hosts[u.Host]
		if !ok {
			addr = l.elsewhere
		}
		c := *u
		c.Host = addr
		hostOf[addr] = u.Host
		local.URLs[i] = &c
	}
	dir, id, err := l.fetcher.Load().Resolve(ctx, local)
	if id != nil {
		c := *id
		c.Host = hostOf[id.Host]
		id = &c
	}
	return dir, id, err
}
