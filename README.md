# Aegis

Aegis is a Caddy module that checks
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
signatures on incoming requests and tells the rest of the Caddy config the
outcome of each check.

## Install

Build Caddy with the module using [xcaddy](https://github.com/caddyserver/xcaddy)
and Go 1.27 or later:

```sh
go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest build --with github.com/kauricre/aegis
```

This writes a `caddy` binary to the current directory. Aegis needs Caddy
v2.11.4 or later; xcaddy builds the latest Caddy release unless told
otherwise.

To test changes that are merged but not released, build from `main`:

```sh
go run github.com/caddyserver/xcaddy/cmd/xcaddy@latest build --with github.com/kauricre/aegis@main
```

Replace `main` with a commit hash to build one specific merge.

## Minimal Caddyfile

```caddyfile
example.com {
	web_bot_auth

	@openai vars {web_bot_auth.agent} https://chatgpt.com/.well-known/http-message-signatures-directory
	handle @openai {
		reverse_proxy app:8080
	}

	handle {
		reverse_proxy anubis:8923 {
			header_up X-Real-IP {remote_host}
		}
	}
}
```

`web_bot_auth` checks the signature of every request, writes the outcome
(`verified`, `invalid` or `unverified`) to the `{web_bot_auth.outcome}`
placeholder and the agent of a verified request to `{web_bot_auth.agent}`, and
passes the request on. Routes decide what each request gets: here, verified
requests from OpenAI's agent go to the app at `app:8080` and all others to
[Anubis](https://github.com/TecharoHQ/anubis) at `anubis:8923`. The
`header_up` line passes the client's IP to Anubis, as Anubis's Caddy docs
show. To try Aegis without an app or Anubis, see
[Check the setup](#check-the-setup).

Signatures verify only on requests that reach Caddy over HTTPS. Over plain
HTTP, a signed request gets `invalid` with reason `insecure_transport`; for a
server in front of Caddy that ends HTTPS, see
[Caddy behind another HTTPS server](#caddy-behind-another-https-server).

Aegis verifies signatures made with these keys: Ed25519, ML-DSA-44, RSA-PSS
SHA-512 with at least 2048 bits, ECDSA P-256 and ECDSA P-384. By default it
accepts only ML-DSA-44 and Ed25519, as Cloudflare's `web-bot-auth` crate
does; the others need [`algorithms`](#signatures-and-algorithms). An ML-DSA-44
key is a JWK with `"kty":"AKP"` and `"alg":"ML-DSA-44"`. Aegis ignores any
other key in a key directory, such as an ML-DSA-65 key, so a signature made
with it gets `unverified` with reason `key_unknown`.

`verified` says which agent signed a request, not that the agent is one to
trust: anyone who serves a key directory over HTTPS can sign requests that get
`verified`. Grant access by the full `{web_bot_auth.agent}`, as here. Route on
`verified` alone, as `require` does, only where any agent may have access.
[`allowed_hosts`](#settings) limits the hosts Aegis downloads key directories
from, but a key directory at any URL on a listed host counts, so it does not
pin an agent.

## Check the setup

`./caddy list-modules | grep web_bot_auth` prints `http.handlers.web_bot_auth`
when the module is in the build. To see the outcome of each request, try a
site that responds with it. Save it as `Caddyfile` next to `caddy` and run
`./caddy run`:

```caddyfile
{
	auto_https disable_redirects
	skip_install_trust
}

localhost:8443 {
	web_bot_auth
	respond "{web_bot_auth.outcome} {web_bot_auth.reason} {web_bot_auth.agent}"
}
```

Caddy serves `localhost:8443` over HTTPS with a certificate from its own local
certificate authority. The global options keep Caddy off ports 80 and 443,
which Linux reserves for root by default, and keep that authority out of the
system's trusted certificates, so `curl` needs `-k`. An unsigned request, such
as `curl -k https://localhost:8443`, gets `unverified no_signature`.

A signed request gets `verified` only when Aegis can download the agent's key
directory: over HTTPS, with a publicly trusted certificate, from a public
address. To send signed test requests, sign them with the `Signer` of
[samesame](https://github.com/TecharoHQ/samesame), the library whose
verification code Aegis carries a copy of, and serve the agent's key directory
from a public HTTPS host; samesame's README shows both. A key directory on
`localhost` or a private network gets `unverified` with reason
`discovery_failed`.

## Examples

[`examples/`](examples) holds complete Caddyfiles:

- [`observe-anubis.caddyfile`](examples/observe-anubis.caddyfile): `observe`, with one agent routed to the app, all other requests to Anubis, and each outcome in the access log
- [`enforce.caddyfile`](examples/enforce.caddyfile): `enforce` on the whole site
- [`require-api.caddyfile`](examples/require-api.caddyfile): `require` on an API path only
- [`front-server.caddyfile`](examples/front-server.caddyfile): Caddy behind a front server on the same machine that sends plain HTTP

## Placement

`web_bot_auth` checks each signature against the method and URL the request
arrived with, so `method`, `rewrite`, `uri`, `try_files` and `handle_path` do
not break signatures, even when they run first.

Headers are checked as they are when `web_bot_auth` runs, so a directive that
changes a header the signature covers before then breaks the signature. For
example, `request_header` setting `Host` makes the outcome `invalid`.

`web_bot_auth` never checks the request body. A signature can cover a
`Content-Digest` header, but nothing compares that digest with the body, so a
request whose body differs from the one the agent signed still gets
`verified`. A signature that covers a trailer field gets `invalid` with reason
`bad_signature`.

In Caddy's default directive order, `web_bot_auth` runs before `method`, so
before `rewrite`, `uri`, `try_files`, `request_header` and `handle_path`.
Inside a `route` block, directives run in the order they are written, so put
`web_bot_auth` first there.

## Placeholders

`web_bot_auth` sets these placeholders on every request, for use in matchers,
headers and logs:

| Placeholder | Value |
|---|---|
| `{web_bot_auth.outcome}` | `verified`, `invalid` or `unverified` |
| `{web_bot_auth.signed}` | `false` when the request has no Web Bot Auth signature (reason `no_signature`), else `true` |
| `{web_bot_auth.reason}` | why the request is not verified, as one of the codes below; empty when verified |
| `{web_bot_auth.agent}` | the full URL Aegis downloaded the agent's key directory from, without its query, for example `https://chatgpt.com/.well-known/http-message-signatures-directory`; see [Signature-Agent](#signature-agent); empty unless verified |
| `{web_bot_auth.keyid}` | the thumbprint of the key that verified the signature; empty unless verified |
| `{web_bot_auth.label}` | the label of the signature that verified; empty unless verified |

Reason codes: `no_signature`, `malformed`, `insecure_transport`, `profile`,
`not_yet_valid`, `expired`, `validity_too_long`, `bad_signature`,
`key_unknown`, `discovery_failed`, `nonce_required`, `replay`, `nonce_store`,
`too_many_signatures`, `ambiguous`, `unsupported_algorithm`, and `other` for an
error this version of Aegis does not know. `ambiguous` and
`unsupported_algorithm` are explained under
[Signatures and algorithms](#signatures-and-algorithms).

Besides signature headers that do not parse, `malformed` covers a signature
label that appears twice in `Signature-Input` or in `Signature`, on one line or
across lines, and a signature that covers the same component twice, when it
is the one Aegis checks.

To route one agent, match the full URL of its key directory:

```caddyfile
@openai vars {web_bot_auth.agent} https://chatgpt.com/.well-known/http-message-signatures-directory
```

To find an agent's URL, read the `agent` field of the module's log entries for
its verified requests, or `web_bot_auth.agent` in the access log; see
[Logs](#logs).

Directives that run before `web_bot_auth`, and their matchers, cannot use the
placeholders. In Caddy's default directive order, these include `vars`,
`header` and `redir`: a `header` that sets `{web_bot_auth.outcome}`
sends that text unreplaced. Defer `header` with `>`, which sets the header as
the response is written:

```caddyfile
header >Web-Bot-Auth-Outcome {web_bot_auth.outcome}
```

A request that `web_bot_auth` blocks gets no deferred header; a `header` in
`handle_errors` can set it there.

## Signature-Agent

An agent names its key directory in the `Signature-Agent` header. Aegis reads
it as
[`draft-ietf-webbotauth-httpsig-protocol-01`](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol-01/)
defines it, and where the draft leaves a case open, as Cloudflare's
`web-bot-auth` crate 0.9.0 does. The test suite checks one set of requests
with both Aegis and that crate and lists every request where their outcomes
differ, with the reason. These forms verify:

| `Signature-Agent` | Aegis downloads | `{web_bot_auth.agent}` |
|---|---|---|
| `sig1="https://agent.example/jwks.json"` | that URL | `https://agent.example/jwks.json` |
| `sig1="https://agent.example/.well-known/http-message-signatures-directory"` | that URL | that URL |
| `sig1="https://agent.example"` | `https://agent.example/.well-known/http-message-signatures-directory`, and only when that answers `404` or `410`, `https://agent.example` itself | the URL that answered |
| `"https://chatgpt.com"`, the older single-string form that ChatGPT sends | `https://chatgpt.com/.well-known/http-message-signatures-directory` only | that URL |

The agent value is the URL that answered, without its query, with the scheme
and host in lowercase and without the port `443`. A key directory at the
well-known path must be served as
`application/http-message-signatures-directory+json`, and Aegis ignores a key
there whose `kid` is not the key's thumbprint. At any other URL, any media
type is accepted, a `kid` is the agent's own label, and keys are matched by
thumbprint.

The signature must cover the member it is attributed to:
`"signature-agent";key="sig1"` covers the member `sig1`, whatever the
signature's label. The bare `"signature-agent"` covers the whole header, which
works only when the header holds one member without a parameter. A signature
that covers several members is attributed to the one named like its label.
These get `invalid` with reason `profile`: a `Signature-Agent` header that the
signature does not cover, a covered member that the header does not have,
several covered members none of which is named like the label, and a bare
`"signature-agent"` over several members.

A member with a parameter, such as `;type=cimd`, is ignored, so a signature
that covers it gets `unverified` with reason `key_unknown`. So does a URL with
a user name or a fragment, and the single-string form covered as
`"signature-agent";key=...`. A header that does not parse, is empty, has a
member that is not a String, or has a member without a parameter that is not
an `https` URL with a host gets `invalid` with reason `malformed`.

What each value costs in downloads is under [Settings](#settings).

## Signatures and algorithms

`algorithms` lists the signature algorithms Aegis accepts, most preferred
first. The names are `ml-dsa-44`, `ed25519`, `rsa-pss-sha512`,
`ecdsa-p256-sha256` and `ecdsa-p384-sha384`, and the default is
`ml-dsa-44 ed25519`, the default of Cloudflare's `web-bot-auth` crate 0.9.0.
An agent that signs with RSA-PSS or ECDSA verifies only where its algorithm is
listed:

```caddyfile
web_bot_auth {
	algorithms ml-dsa-44 ed25519 rsa-pss-sha512
}
```

A request can carry several Web Bot Auth signatures, for example an ML-DSA-44
and an Ed25519 one from an agent that moves to ML-DSA-44. Aegis checks
exactly one of them, chosen as the crate chooses, and the request gets that
signature's outcome:

- A signature whose `alg` parameter names an algorithm that `algorithms` does not list is left out.
- When one signature is left, Aegis checks it, with or without `alg`.
- When several are left, Aegis checks the one whose `alg` comes first in `algorithms`. If any of them has no `alg`, or two share that first algorithm, the request gets `invalid` with reason `ambiguous`, which `enforce` and `require` block with `403`.
- When none is left, the request gets `unverified` with reason `unsupported_algorithm`, which only `require` blocks, with a challenge.

`max_signatures` counts the signatures before one is chosen. The others are
never checked, so one that is broken in itself, such as one that covers a
component twice, does not change the outcome. Problems in the signature
headers as a whole still make the request `malformed`, whichever signature
they are in: headers that do not parse, a label repeated in `Signature-Input`
or `Signature`, a label missing from `Signature`, and an `alg` or `keyid`
that is not a String.

`alg` is optional: without it, the key's algorithm decides. A signature whose
`alg` differs from its key's algorithm gets `invalid` with reason `profile`.
A signature whose key's algorithm `algorithms` does not list gets
`unverified` with reason `unsupported_algorithm`.

The checked signature must cover `"@authority"` or `"@target-uri"` without
parameters. A signature that covers another one, as `"signature";key="x"`,
must also cover `"signature-input";key="x"` and every component that `x`
covers. Otherwise it gets `invalid` with reason `profile`.

## Modes

`mode` decides which requests `web_bot_auth` blocks, by outcome. Unsigned
requests are `unverified`.

| Mode | `verified` | `invalid` | `unverified` |
|---|---|---|---|
| `observe` (default) | passed on | passed on | passed on |
| `enforce` | passed on | blocked | passed on |
| `require` | passed on | blocked | blocked with a challenge |

A blocked request gets the status code Aegis uses for its reason: `400`
for `malformed`, `429` for `replay`, and `403` for any other. A challenge is a
`403` response with an `Accept-Signature` header that tells the agent how to
sign its request.

Start in `observe` and read the outcomes in the [access log](#access-log)
before blocking anything. Correctly signed requests can still be `invalid`,
for example through clock skew or a server in front of Caddy that changes a
signed header.

`enforce` never blocks `unverified` requests. A key directory that cannot be
downloaded, or that lacks the signing key, says nothing against the agent, and
blocking on it would let one outage of that key directory block the agent on
every site that runs Aegis.

`require` is for endpoints meant only for agents, such as an API or a feed.
Scope it to them, never the whole site:

```caddyfile
example.com {
	handle /feed/* {
		web_bot_auth {
			mode require
		}
		reverse_proxy feed:8080
	}

	handle {
		web_bot_auth
		reverse_proxy app:8080
	}
}
```

`require` lets every `verified` request through, whichever agent signed it. To
let only some agents through, route on the full `{web_bot_auth.agent}` of each,
as in [Minimal Caddyfile](#minimal-caddyfile), and refuse the others.
[`allowed_hosts`](#settings) in that `web_bot_auth` gives requests from agents
on other hosts `unverified` and the challenge, but lets through an agent that
names a key directory at any URL on a listed host.

Blocked requests go through Caddy's error handling, so `handle_errors` can
change the response, and the `{web_bot_auth.*}` placeholders are set there.

## Identity header

`identity_header` names a request header that tells the app behind Caddy
which agent sent each verified request:

```caddyfile
web_bot_auth {
	identity_header Web-Bot-Auth-Agent
}
```

On a `verified` request, the header holds the full URL of the agent's key
directory, the value of `{web_bot_auth.agent}`.

`web_bot_auth` first removes any copy of the header that the client sent,
from every request it handles, whatever the outcome. Without that, any client
could send the header itself and pass as a verified agent. Blocked requests
lose it too, because `handle_errors` routes can still send them to the app.
Copies whose names differ only in case, `-`, `_` or `.` go too, because
CGI-style apps, such as a PHP app behind `php_fastcgi`, read all of them as
one variable: for `Web_Bot_Auth_Agent`, the client's `Web-Bot-Auth-Agent`
would otherwise reach the app as `HTTP_WEB_BOT_AUTH_AGENT`.

Only requests that a `web_bot_auth` with `identity_header` handles lose the
client's copy. A request that its matcher skips, or that takes a route without
it, reaches the app with the copy, so put such a `web_bot_auth`, with no
matcher, in every route that reaches the app. In the `require` example under
[Modes](#modes), each of the two `web_bot_auth` directives covers only its own
route.

The header is removed before the signature is checked, so a signature that
covers it never verifies. Pick a name that agents do not send, never
`Signature`, `Signature-Input` or `Signature-Agent`.

Without `identity_header`, `web_bot_auth` neither removes nor sets any request
header.

## Settings

Every setting is optional. `mode` is described in [Modes](#modes),
`identity_header` in [Identity header](#identity-header), and `nonce_store`
and `nonce_store_timeout` in [Shared nonce store](#shared-nonce-store).
`nonce_store_timeout` is applied by Aegis, with a default of its own, `250ms`,
and `algorithms`, described in
[Signatures and algorithms](#signatures-and-algorithms), has a default of its
own too, `ml-dsa-44 ed25519`. The others go to the code that checks the signatures, which Aegis copied from
[samesame](https://github.com/TecharoHQ/samesame) v1.0.0, and an absent one
keeps samesame's default.

```caddyfile
web_bot_auth {
	mode                   observe|enforce|require
	identity_header        <name>
	allowed_hosts          <host...>
	fetch_timeout          <duration>
	max_directory_size     <size>
	ttl                    <duration>
	min_ttl                <duration>
	max_ttl                <duration>
	negative_ttl           <duration>
	max_cache_entries      <n>
	max_concurrent_fetches <n>
	max_validity           <duration>
	clock_skew             <duration>
	max_signatures         <n>
	algorithms             <name...>
	max_nonces             <n>
	nonce_store            <name> { ... }
	nonce_store_timeout    <duration>
}
```

| Setting | What it sets | Default (samesame v1.0.0) |
|---|---|---|
| `allowed_hosts` | the only hosts that key directories are downloaded from, at any URL on them | any host |
| `fetch_timeout` | how long one key directory download may take | `5s` |
| `max_directory_size` | the largest key directory accepted, after decompression | `64KiB`; Aegis also accepts at most 32 keys |
| `ttl` | how long a downloaded key directory stays fresh when its response sets no cache lifetime | `1h`; a response with `no-store` or `no-cache` stays fresh for `min_ttl` |
| `min_ttl`, `max_ttl` | the shortest and longest time a downloaded key directory stays fresh, whatever its response or `ttl` says | `1m`, `24h` |
| `negative_ttl` | the base of the wait after a failed download before the next one | `30s`: the first failure waits 15s to 30s, each further failure doubles the wait, a `Retry-After` raises it, and it never exceeds 5m |
| `max_cache_entries` | the most key directories cached at once, counting those whose download failed | `10000` |
| `max_concurrent_fetches` | the most key directory downloads in flight at once, across all agents, and the most lookups at once of agents whose key directory has not been downloaded | `64` |
| `max_validity` | the longest time from `created` to `expires` accepted in a signature | `24h` |
| `clock_skew` | the tolerance applied to `created` and `expires` | `1m` |
| `max_signatures` | the most signatures one request may carry; a request with more gets `invalid` | `4` |
| `algorithms` | the signature algorithms accepted, most preferred first; see [Signatures and algorithms](#signatures-and-algorithms) | `ml-dsa-44 ed25519`, set by Aegis |
| `max_nonces` | the most nonces remembered at once to detect replays, across all agents | `65536` |
| `nonce_store` | the module that keeps the nonces in place of this instance's memory; see [Shared nonce store](#shared-nonce-store) | memory |
| `nonce_store_timeout` | how long one `nonce_store` check may take; needs `nonce_store` | `250ms`, set by Aegis |

Durations take Caddy's units, such as `30s`, `1h` or `2d`, and sizes take
units such as `64KiB` or `1MB`. Zero and negative values fail config load, and
so does a `min_ttl` greater than `max_ttl`, where an absent one counts as
samesame's default, and an `algorithms` that is empty or has a name it does
not know or names twice. In JSON config, the settings are fields of the
`web_bot_auth` handler with the same names; `max_directory_size` is in bytes,
`algorithms` is a list of strings, and `nonce_store` is an object that names the module in `store`, next to the
module's own settings: `"nonce_store": {"store": "<name>", ...}`.

A stale key directory is downloaded again when a signed request names it.
While those downloads fail, Aegis keeps using the stale directory, so
`max_ttl` does not limit how long a key keeps verifying.

Aegis remembers up to `max_cache_entries` agents whose key directory has been
downloaded, and requests that name one of them go straight to the cache. A
signed request that names any other agent, such as a new one or one whose
downloads have only failed, waits while `max_concurrent_fetches` lookups of
such agents are running, and requests that name the same agent share one
lookup. A request stops waiting when its client disconnects, and a lookup that
no request waits for any more is dropped before it starts, so these requests
queue no downloads for clients that are gone. A started lookup counts until
it is answered, also once no request waits for it.

All `web_bot_auth` directives with the same key discovery settings, in any
site, share one cache of downloaded key directories. Those settings are
`allowed_hosts`, `fetch_timeout`, `max_directory_size`, `ttl`, `min_ttl`,
`max_ttl`, `negative_ttl`, `max_cache_entries` and `max_concurrent_fetches`.
`algorithms` is not one of them and does not keep directives from sharing
nonces either. An agent's key directory is then downloaded once for all of them, and
`max_cache_entries` and `max_concurrent_fetches` limit them together. A config
reload keeps the cache when a directive of the new config has the same
settings, so the reload makes no agent wait for a new download. Settings are
the same only when written the same: an absent setting differs from one set to
samesame's default, so a directive without `fetch_timeout` and one with
`fetch_timeout 5s` use separate caches, and a reload that adds
`fetch_timeout 5s` starts a new cache.

Discovery is open by default: Aegis downloads the key directory of any agent
that signs a request. Aegis downloads only over HTTPS, follows no
redirects, and connects only to public addresses; no setting changes that.
Anyone who serves a key directory from a public HTTPS host can therefore sign
requests that get `verified`. To trust only some agents, match the full
`{web_bot_auth.agent}` in routes.

Each distinct key URL that agents name costs a download. Aegis caches each
`Signature-Agent` value it has looked up as an entry of its own, so the same
value is downloaded again only once its key directory goes stale or, after a
failure, once the wait that `negative_ttl` sets has passed, and two values
that differ in path or query are downloaded separately. A value that names
only an origin can cost two downloads, of the well-known URL and then of the
origin itself, and its well-known URL is downloaded once for each query such a
value carries. One host can therefore receive as many downloads as distinct
URLs are named on it. In all, at most `max_concurrent_fetches` downloads run
at once and at most `max_cache_entries` values are cached; when the cache is
full, each new value pushes out another, preferring one that is stale and not
waiting after a failure. `allowed_hosts` is the setting that limits which
hosts Aegis contacts.

`allowed_hosts` limits discovery to the listed hosts. A correctly signed
request from an agent on any other host gets `unverified` with reason
`discovery_failed`, and Aegis never contacts that host. On a listed host, a
key directory at any URL counts, because an agent may name any URL as its key
directory, also a path where the host's users publish files: `allowed_hosts
chatgpt.com` admits more than ChatGPT's agent. To pin an agent, match its full
`{web_bot_auth.agent}` in routes. Write each host of the agent's
`Signature-Agent` value in lowercase, with the port only when it is not 443.

```caddyfile
web_bot_auth {
	allowed_hosts chatgpt.com
}
```

## Replay protection

A signature stays valid until its `expires` time, so anyone with a copy of a
signed request can send it again: a replay. `web_bot_auth` remembers the
nonce of each verified signature, a random value that the agent puts into
that signature only, for as long as the signature can verify: until
`expires` plus `clock_skew`. A later request whose signature comes from the
same agent and has the same nonce gets `invalid` with reason `replay`, which
`enforce` and `require` block with a `429`. Replay protection is always on.

The nonces are kept in memory by default, which supports one Caddy instance.
**With several instances, such as behind a load balancer, use `nonce_store`**
([Shared nonce store](#shared-nonce-store)). With memory, a replay sent to
another instance gets `verified`. Aegis cannot see other instances, so it cannot
refuse such a config.

A correctly signed request without a nonce gets `verified`, also when it is
sent again: nothing tells a replay of it from the original.

All `web_bot_auth` directives without `nonce_store` and with the same
`max_nonces`, in any site, share the nonces they remember, so a replay gets
`replay` whichever of them checks it. That matters because a signature that
covers only the host, not the path, verifies on every path of the site: in
the `require` example under [Modes](#modes), a signed request with a nonce to
a path outside `/feed/`, replayed to `/feed/`, gets `replay`, and `require`
blocks it. A request that several directives check, such as a site-wide
`web_bot_auth` and one inside a `handle` block, is not a replay of itself:
each of them can verify it.

`max_nonces` sets how many nonces the directives with that value remember at
once, together. When they remember that many, each new nonce makes them
forget the soonest-expiring nonce of the agent with the most nonces, and a
replay of the forgotten one gets `verified`. Once an agent that floods the
site with signed requests holds more nonces than any other agent, each of its
new nonces pushes out one of its own.

A config reload keeps the nonces of each `max_nonces` value that a directive
of the new config still has. An absent `max_nonces` counts as a value of its
own, different from `max_nonces 65536`, samesame's default: directives with
one and the other remember separate nonces, and a reload from one to the
other forgets them.

The nonces are kept in memory, which limits the protection:

- A replay sent to another Caddy instance gets `verified`. Several instances need `nonce_store`, as said above.
- Directives with different `max_nonces` values remember separate nonces, so a replay sent to a path that a directive with another value checks gets `verified`, once per value.
- Directives that share nonces but have different `clock_skew` values remember each nonce until `expires` plus the `clock_skew` of the directive that verified it first. Until the larger `clock_skew` also runs out, a replay sent to a directive with that larger value gets `verified`.
- A config reload forgets the nonces of each `max_nonces` value that no directive of the new config has.
- A request that carries several Web Bot Auth signatures, each with its own nonce, can get `verified` once per signature, also with `nonce_store`. Only the nonce of the signature a directive checks is remembered, so a replay with that signature removed is checked by another one, whose nonce was never remembered. Directives with different `algorithms` can check different signatures of the same request, so a replay sent to a path that a directive with other `algorithms` checks can get `verified` without removing anything.

## Shared nonce store

`nonce_store` keeps the nonces in a module of the `http.web_bot_auth.nonce_stores`
namespace, such as one backed by Redis, in place of this instance's memory.
Every instance that uses the same store sees the same nonces, so a replay gets
`replay` whichever instance receives it. Aegis ships no store. Each one is a
separate Caddy module that you build in, and its own docs list its settings.

```caddyfile
web_bot_auth {
	nonce_store <name> {
		<the module's settings>
	}
	nonce_store_timeout 250ms
}
```

`max_nonces` sizes the in-memory store and does not apply with `nonce_store`,
so setting both fails config load. So does `nonce_store_timeout` without
`nonce_store`.

Directives share nonces by store. Directives whose `nonce_store` modules report
the same key, which each module defines, read and write the same nonces, and a
request that several of them check is not a replay of itself, as with memory.
A directive with `nonce_store` and one without remember separate nonces. A
config reload keeps the nonces of a store that holds them outside Caddy, and
the in-memory nonces of directives without `nonce_store` stay as
[Replay protection](#replay-protection) says.

In a chain of Aegis tiers, such as one Caddy in front of another, each tier
needs its own store, and with Redis its own `key_prefix`. The second tier sees
every request after the first has recorded its nonce, so with a shared store it
gets `replay` for every one.

### When the store fails

When the store returns an error or does not answer within
`nonce_store_timeout`, a request whose signature verifies and has a nonce gets
`unverified` with reason `nonce_store`. A correctly signed request without a
nonce never reaches the store and still gets `verified`. The mode treats
`nonce_store` as any other `unverified` outcome:

| Mode | Correctly signed request with a nonce while the store fails |
|---|---|
| `observe` (default) | passed on as `unverified` |
| `enforce` | passed on as `unverified` |
| `require` | blocked with a challenge |

So `require` blocks agents that sign with a nonce until the store answers
again.

A check waits at most `nonce_store_timeout`, `250ms` by default, also when the
module ignores the deadline. After a failure, Aegis does not ask the store for
10s: checks in that time fail at once, without waiting. Once 10s have passed
since the last failure, one check asks the store again, and the others keep
failing at once until it ends. If it fails, the 10s start over, and if it gets
an answer, the store counts as answering again. Directives with the same store
share this state, also across config reloads. A check that ends because its
client disconnected does not count as a failure of the store, and a check that
started before the last failure does not count as an answer.

`web_bot_auth` logs one warning when a store starts failing and one `info`
line when it answers again, not a line per failed check. Both carry the store's
key in `store`, and the warning carries the error in `error`.

| Level | Message |
|---|---|
| `warn` | `nonce store failed: signed requests get unverified with reason nonce_store until it answers` |
| `info` | `nonce store answers again` |

Aegis does not fall back to this instance's memory while the store fails. A
replay sent to another instance would then get `verified`, and the Web Bot Auth
draft (`draft-ietf-webbotauth-httpsig-protocol-01`, Appendix C.6) rules that
out: "If that state is unavailable, the verifier should not treat signature
validation as evidence that replay was detected or prevented."

## Writing a nonce store

A nonce store is a Caddy module with an ID in the `http.web_bot_auth.nonce_stores`
namespace that implements `aegis.NonceStore`:

```go
type NonceStore interface {
	CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error)
	NonceStoreKey() string
}
```

- `scope` is the agent's key directory URL, or `keyid:` and the `keyid` for static keys.
- `until` is the signature's `expires` plus `clock_skew`, after which the nonce may be forgotten.
- `CheckAndRecord` must check and record atomically, and return `true` when the nonce is fresh. Aegis calls it concurrently.
- `ctx` carries the `nonce_store_timeout` deadline. `CheckAndRecord` must return once `ctx` is done.
- `CheckAndRecord` returns an error only when the store cannot answer. Every error makes the request `unverified` with reason `nonce_store` and counts as the store failing: checks of that store then fail at once for at least 10s, in every directive with the same store, as [When the store fails](#when-the-store-fails) says.
- `NonceStoreKey` is equal for two stores exactly when they read and write the same nonces. It must not contain secrets, because Aegis logs it.

Aegis applies `nonce_store_timeout` and the skip window around the module, so
the module needs no timeout of its own.

To be set in a Caddyfile, the module also implements `caddyfile.Unmarshaler`.
Its `UnmarshalCaddyfile` gets the tokens from `<name>` to the end of the block.
Without it, a Caddyfile that names the module fails to adapt, and only JSON
config can use the module.

## Caddy behind another HTTPS server

Signatures must be sent over HTTPS. A signed request gets `invalid` with reason
`insecure_transport` unless `web_bot_auth` can tell that the client used HTTPS.
When a front server, such as a load balancer, a CDN or a tunnel, ends the
client's TLS in front of Caddy, Caddy sees only the front server's connection,
and the way that connection reaches Caddy decides whether signatures verify.

### Preferred: re-encryption or TLS passthrough

With re-encryption, the front server opens its own HTTPS connection to Caddy.
With TLS passthrough, it routes the client's TLS connection to Caddy by SNI
without decrypting it. Either way, Caddy ends TLS itself and every hop is
encrypted, so signatures verify with no setting and no trusted header.

A re-encrypting front server must:

- keep the client's `Host` header, which signatures cover;
- send SNI, or Caddy needs the `default_sni` global option to pick a certificate;
- redirect clients that use plain HTTP to HTTPS, instead of forwarding their requests to Caddy over HTTPS, which would make a signature sent in plaintext verify.

With TLS passthrough, Caddy needs certificates for the site's names, so the
front server must also pass Caddy's ACME challenges through, unless Caddy uses
the DNS challenge. To keep client IPs, have the front server send the PROXY
protocol, and put Caddy's `proxy_protocol` listener wrapper, with `allow` for
the front server, before `tls`.

### Otherwise: plain HTTP from a trusted front server

When the front server sends plain HTTP, `web_bot_auth` takes the scheme from
its `X-Forwarded-Proto` header, but only when Caddy's `trusted_proxies` server
option holds the front server. If the header appears more than once,
the last one decides: `https` or `wss` means HTTPS, anything else plain HTTP.
From any other peer, the header is ignored. `web_bot_auth` has no setting for
this.

```caddyfile
{
	servers {
		trusted_proxies static 10.0.0.5
		trusted_proxies_strict
	}
}

http://example.com {
	web_bot_auth
	reverse_proxy app:8080
}
```

The site address starts with `http://`, or Caddy redirects the front server's
plain-HTTP requests to HTTPS. For a front server that reaches Caddy over a Unix
socket, use `trusted_proxies_unix` instead.

Use this only when nobody can watch the hop from the front server to Caddy,
best with both on the same machine. Signatures cross that hop in plaintext, and
anyone who reads them there can replay them, within the limits of
[replay protection](#replay-protection).

`trusted_proxies` is not specific to `web_bot_auth`: `reverse_proxy` and the
client IP also trust headers from the peers it holds. In turn, each of those
peers can make a signature sent over plain HTTP count as HTTPS, so each must set
`X-Forwarded-Proto` itself, replacing any value from the client.

Set `trusted_proxies_strict` beside `trusted_proxies`, for the client IP.
Without it, Caddy takes the leftmost address in `X-Forwarded-For`, which the
client controls: a client that sends `X-Forwarded-For: 127.0.0.1` is logged as
`127.0.0.1`. With it, Caddy reads the header from the right and takes the first
address that `trusted_proxies` does not hold. That address is the client's only
when each front server adds the address of its own peer at the end of
`X-Forwarded-For`, or replaces the header: a front server that passes the
client's header on unchanged leaves the client's own value at the end. The
option changes only the client IP, not how `web_bot_auth` reads
`X-Forwarded-Proto`.

### Front server config

| Front server | Re-encryption or TLS passthrough | Plain HTTP to Caddy |
|---|---|---|
| nginx | `proxy_pass https://<caddy>;` with `proxy_set_header Host $host;`, `proxy_ssl_server_name on;` and `proxy_ssl_name $host;`. Passthrough: the `stream` module with `ssl_preread on;` | `proxy_pass http://<caddy>;` with no path after the address, `proxy_set_header Host $host;`, `proxy_set_header X-Forwarded-Proto $scheme;` and `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` |
| HAProxy | `ssl` on the `server` line; HAProxy 3.4 sends the request's host as SNI by default. Passthrough: `mode tcp`, routing on `req.ssl_sni` | `http-request set-header X-Forwarded-Proto %[ssl_fc,iif(https,http)]`, not `add-header X-Forwarded-Proto https if { ssl_fc }`, which keeps a client's own value on plain-HTTP listeners; and `option forwardfor`, not `option forwardfor if-none`, which keeps a client's own `X-Forwarded-For` |
| Traefik | Passthrough: a TCP router with `tls.passthrough: true` | Nothing: by default, Traefik sets `X-Forwarded-Proto` and `X-Forwarded-For` and removes the client's values |
| Cloudflare | SSL/TLS encryption mode "Full (strict)" | Not "Flexible": see below |
| Cloudflare Tunnel | An `https://` service with `matchSNItoHost: true` under `originRequest` | An `http://127.0.0.1:<port>` service, with `trusted_proxies static 127.0.0.1/32` and `trusted_proxies_strict`; Cloudflare adds the client's address at the end of `X-Forwarded-For`. Do not set `httpHostHeader` |
| Tailscale Funnel | `tailscale funnel --tcp=443 tcp://localhost:<port>` | `tailscale funnel <port>`, which sets `X-Forwarded-Proto: https` and replaces `X-Forwarded-For`, with `trusted_proxies static 127.0.0.1/32` and `trusted_proxies_strict`. Avoid Unix socket targets, which get `Host: localhost`, and `--set-path`, which changes the path |

Some front server setups break signatures or expose them:

- Cloudflare "Flexible" sends requests from Cloudflare to Caddy over plain HTTP, so signatures cross the internet in plaintext. Use "Full (strict)".
- nginx replaces `Host` with the address in `proxy_pass` unless `proxy_set_header Host $host;` is set, and signatures then get `invalid`.
- Traefik removes `.` and `..` segments and duplicate slashes from paths, decodes percent-encoded unreserved characters, uppercases other percent-encodings, and turns `;` into `&` in queries. A signature that covers the path or query of a request Traefik changes gets `invalid`; samesame's own signer covers only the host and `Signature-Agent`. Traefik's docs call turning `sanitizePath` off unsafe.
- Fix `Host` at the front server: `web_bot_auth` never reads `X-Forwarded-Host`, because trusting it would let a signature made for one site verify on another.

After each config load, the first signature that gets `insecure_transport`
makes `web_bot_auth` log a warning that names the fix: if the request carried
`X-Forwarded-Proto` from a peer that Caddy does not trust as a proxy, add the
front server to `trusted_proxies`, or set `trusted_proxies_unix` for a Unix
socket; otherwise, use re-encryption, or send `X-Forwarded-Proto` from a front
server that Caddy trusts as a proxy. Each `web_bot_auth` handler logs the
warning at most once per config load, so several `web_bot_auth` directives, or
one in a site on several ports, can each log it.

## Logs

`web_bot_auth` logs each signed request at `debug`, with the message
`checked signature` and the fields `outcome`, `reason`, `agent`, `keyid`,
`label`, `signed` and `remote_ip`. It logs nothing for unsigned requests and
never logs a `Signature` header value. The entry does not name the request's
host or path; the [access log](#access-log) shows the outcome next to them.

Caddy logs at `INFO` by default, so to see these entries, add a log for the
module to the global options, the block that comes first in the Caddyfile.
Like Caddy's other logs, it writes to stderr unless it sets an `output`:

```caddyfile
{
	log web_bot_auth {
		level DEBUG
		include http.handlers.web_bot_auth
	}
}
```

The warning that `web_bot_auth` logs for `insecure_transport` is described
under [Caddy behind another HTTPS server](#caddy-behind-another-https-server),
and the lines it logs when a `nonce_store` fails and answers again under
[When the store fails](#when-the-store-fails).

### Access log

`web_bot_auth` adds a `web_bot_auth` object to each request's entry in Caddy's
access log. It holds the fields `outcome`, `signed`, `reason`, `agent`, `keyid`
and `label`, with the values of the [placeholders](#placeholders) of the same
names, so `web_bot_auth.outcome` in the access log is `{web_bot_auth.outcome}`.
Every entry carries all six fields, also the entry of a request whose client
breaks off the response. A request that passes several `web_bot_auth`
directives carries the object of the last one.

The access log also records request headers, including `Signature`. A
signature can be replayed until it expires, so delete it from the access log
with a filter in the site block:

```caddyfile
example.com {
	web_bot_auth

	log {
		format filter {
			request>headers>Signature delete
		}
	}

	reverse_proxy app:8080
}
```

The filter covers only the access log. At `debug` level, Caddy's error log
also records each request that `web_bot_auth` blocks, with its headers,
including `Signature`.

## License

AGPL-3.0. See [LICENSE](LICENSE).

The verification code in `internal/wba` is copied from
[samesame](https://github.com/TecharoHQ/samesame) v1.0.0, which is AGPL-3.0,
and changed for Aegis. Test vectors, ported tests and the rules for
`Signature-Agent`, signature selection and coverage come from Cloudflare's
[web-bot-auth](https://github.com/cloudflare/web-bot-auth), which is
Apache-2.0. [NOTICE](NOTICE) lists what comes from where, including the other
test vectors.
